import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it as test } from 'mocha'
import vm from 'node:vm'
import { createRequire } from 'node:module'

const { SendThrow } = createRequire(import.meta.url)('../../www/utils/throw.js')

function bridge(_slug, name, exec, window) {
  const filename = new URL(`../../www/${name}.js`, import.meta.url),
    module = { exports: {} }

  vm.runInNewContext(readFileSync(filename, 'utf8'), {
    module,
    ArrayBuffer,
    Uint8Array,
    window,
    require(id) {
      if (id === './utils/throw') return { SendThrow }

      assert.equal(id, 'cordova/exec')
      return exec
    }
  })
  return module.exports
}

const invalid = { name: 'ArgumentError', code: 'INVALID_ARGUMENT' }

test('AES rejects an immutable File reference and rolls back instead of hanging', async () => {
  const actions = [],
    aes = bridge(
      'aes',
      'AES',
      (success, _reject, _service, action) => {
        actions.push(action)
        success(
          action === 'open'
            ? 'transaction'
            : action === 'create'
              ? 'session'
              : action === 'finalize'
                ? 'file:///owned.bin'
                : undefined
        )
      },
      {
        resolveLocalFileSystemURL: (_url, success) =>
          success({
            file: (resolve) =>
              resolve(Object.freeze({ localURL: 'cdvfile://cache/owned.bin' }))
          })
      }
    )

  await assert.rejects(
    aes.open(async (transaction) => {
      const id = await transaction.create({
        key: new Uint8Array(32),
        keyHmac: new Uint8Array(32)
      })

      return transaction.finalize(id)
    }),
    { code: 'OPERATION_FAILED' }
  )
  assert.ok(actions.includes('rollback'))
  assert.ok(!actions.includes('commit'))
})

test('AES File retains authoritative native finalize URL without changing reader URL', async () => {
  const url = 'file:///private-cache/owned-output.bin',
    file = {
      localURL: 'http://127.0.0.1:7800/__cdvfile_cache__/owned-output.bin'
    },
    aes = bridge(
      'aes',
      'AES',
      (success, _reject, _service, action) => {
        success(
          action === 'open'
            ? 'transaction'
            : action === 'create'
              ? 'session'
              : action === 'finalize'
                ? url
                : undefined
        )
      },
      {
        resolveLocalFileSystemURL: (value, success) => {
          assert.equal(value, url)
          success({ file: (resolve) => resolve(file) })
        }
      }
    ),
    output = await aes.open(async (transaction) => {
      const id = await transaction.create({
        key: new Uint8Array(32),
        keyHmac: new Uint8Array(32)
      })

      return transaction.finalize(id)
    })

  assert.equal(output, file)
  assert.equal(file.nativeURL, url)
  assert.equal(
    file.localURL,
    'http://127.0.0.1:7800/__cdvfile_cache__/owned-output.bin'
  )
  assert.equal(
    Object.getOwnPropertyDescriptor(file, 'nativeURL').enumerable,
    false
  )
  assert.equal(
    Object.getOwnPropertyDescriptor(file, 'nativeURL').writable,
    false
  )
})

test('AES passes top-level binary arguments and preserves subarray boundaries', async () => {
  const backing = new Uint8Array([99, 10, 20, 30, 88]),
    data = backing.subarray(1, 4),
    key = new Uint8Array(32),
    iv = new Uint8Array(12),
    tag = new Uint8Array(16),
    aes = bridge('aes', 'AES', (success, _reject, service, action, args) => {
      assert.equal(service, 'AES')
      assert.equal(action, 'encrypt')
      assert.equal(args.length, 6)
      assert.equal(args[0].mode, 'GCM')
      assert.deepEqual(Object.keys(args[0]), ['mode'])
      assert.equal(args[1], key.buffer)
      assert.ok(args[2] instanceof ArrayBuffer)
      assert.deepEqual(new Uint8Array(args[2]), new Uint8Array([10, 20, 30]))
      assert.equal(args[3], null)
      assert.equal(args[4], null)
      assert.equal(args[5], null)
      success('GCM', iv.buffer, args[2], tag.buffer)
    }),
    result = await aes.encrypt({ mode: 'GCM', key, data })

  assert.equal(result.mode, 'GCM')
  assert.deepEqual(result.iv, iv)
  assert.deepEqual(result.data, data)
  assert.deepEqual(result.tag, tag)
  assert.deepEqual(backing, new Uint8Array([99, 10, 20, 30, 88]))
})

test('AES CTR result omits tag and decrypt returns binary, including empty data', async () => {
  const aes = bridge(
      'aes',
      'AES',
      (success, _reject, _service, action, args) => {
        if (action === 'encrypt')
          success('CTR', new ArrayBuffer(16), args[2], null)
        else success(args[2])
      }
    ),
    key = new Uint8Array(16),
    encrypted = await aes.encrypt({
      mode: 'CTR',
      key,
      data: new ArrayBuffer(0)
    }),
    decrypted = await aes.decrypt({ ...encrypted, key })

  assert.equal('tag' in encrypted, false)
  assert.ok(decrypted instanceof Uint8Array)
  assert.equal(decrypted.length, 0)
})

test('AES rejects unsupported binary types and missing IV on decryption', async () => {
  const aes = bridge('aes', 'AES', () => assert.fail('Unexpected native call')),
    key = new Uint8Array(16)

  for (const data of [
    'abc',
    [1, 2],
    new Uint16Array(4),
    new DataView(new ArrayBuffer(8))
  ]) {
    await assert.rejects(aes.encrypt({ mode: 'GCM', key, data }), invalid)
  }

  await assert.rejects(
    aes.decrypt({ mode: 'GCM', key, data: new Uint8Array(0) }),
    invalid
  )
  await assert.rejects(aes.encrypt(null), invalid)
})

test('native errors preserve stable code/message without fallback or retry', async () => {
  const failure = {
      name: 'OperationError',
      code: 'AUTHENTICATION_FAILED',
      message: 'AES-GCM authentication failed.'
    },
    aes = bridge('aes', 'AES', (_success, reject) => reject(failure))

  await assert.rejects(
    aes.decrypt({
      mode: 'GCM',
      key: new Uint8Array(16),
      data: new Uint8Array(0),
      iv: new Uint8Array(12),
      tag: new Uint8Array(16)
    }),
    (error) => error === failure
  )
})

test('AES decryptBytes snapshots visible keys/envelope and wipes after settlement', async () => {
  const backing = new Uint8Array(96).fill(3),
    input = new Uint8Array(82).fill(7)

  let transported

  const aes = bridge(
      'aes',
      'AES',
      (success, _reject, service, action, args) => {
        assert.equal(service, 'AES')
        assert.equal(action, 'decryptBytes')
        transported = args
        assert.deepEqual(
          Array.from(args, (value) => value.byteLength),
          [32, 32, 82]
        )
        assert.equal(new Uint8Array(args[0])[0], 3)
        success(new Uint8Array([9]).buffer)
      }
    ),
    output = await aes.decryptBytes({
      key: backing.subarray(16, 48),
      keyHmac: backing.subarray(48, 80),
      data: input
    })

  assert.equal(output[0], 9)
  for (const value of transported)
    assert.ok(new Uint8Array(value).every((byte) => byte === 0))

  assert.ok(backing.every((byte) => byte === 3))
  assert.ok(input.every((byte) => byte === 7))
})

test('AES decryptBytes rejects malformed inputs and wipes transport copies on rejection', async () => {
  let calls = 0,
    transported

  const aes = bridge(
      'aes',
      'AES',
      (_success, reject, _service, _action, args) => {
        calls++
        transported = args
        reject({ code: 'AUTHENTICATION_FAILED' })
      }
    ),
    key = new Uint8Array(32).fill(6)

  for (const length of [0, 80, 65536 + 82]) {
    await assert.rejects(
      aes.decryptBytes({ key, keyHmac: key, data: new Uint8Array(length) })
    )
  }

  assert.equal(calls, 0)
  await assert.rejects(
    aes.decryptBytes({ key, keyHmac: key, data: new Uint8Array(81) })
  )
  for (const value of transported)
    assert.ok(new Uint8Array(value).every((byte) => byte === 0))

  assert.equal(key[0], 6)
})

test('AES decryptBytes fails closed for malformed native output and clears owned transport', async () => {
  const key = new Uint8Array(32).fill(4)

  for (const output of [null, 3, [], new ArrayBuffer(2)]) {
    let transported

    const aes = bridge(
      'aes',
      'AES',
      (success, _reject, _service, _action, args) => {
        transported = args
        success(output)
      }
    )

    await assert.rejects(
      aes.decryptBytes({ key, keyHmac: key, data: new Uint8Array(82) })
    )
    for (const value of transported)
      assert.ok(new Uint8Array(value).every((byte) => byte === 0))
  }

  assert.equal(key[0], 4)
})

for (const action of ['encryptBytes', 'decryptBytes']) {
  test(`AES ${action} tolerates Cordova exec rewriting binary args to base64`, async () => {
    const key = new Uint8Array(32).fill(3),
      mac = new Uint8Array(32).fill(5),
      input = new Uint8Array(action === 'encryptBytes' ? 17 : 98).fill(7)

    let transported

    const aes = bridge(
        'aes',
        'AES',
        (success, _reject, _service, _method, args) => {
          transported = Array.from(args, (value) => new Uint8Array(value))
          // Android cordova/exec mutates this same args array before dispatch.
          for (let i = 0; i < args.length; i++) {
            args[i] = Buffer.from(args[i]).toString('base64')
          }

          success(new ArrayBuffer(action === 'encryptBytes' ? 98 : 17))
        }
      ),
      output = await aes[action]({ key, keyHmac: mac, data: input })

    assert.equal(output.length, action === 'encryptBytes' ? 98 : 17)
    for (const bytes of transported)
      assert.ok(bytes.every((byte) => byte === 0))

    assert.ok(key.every((byte) => byte === 3))
    assert.ok(mac.every((byte) => byte === 5))
    assert.ok(input.every((byte) => byte === 7))
  })

  for (const size of [0, 1, 65536]) {
    test(`AES ${action} bridges exact ${size}-byte plaintext boundary`, async () => {
      const key = new Uint8Array(32).fill(3),
        mac = new Uint8Array(32).fill(5),
        length = size + (action === 'decryptBytes' ? 81 : 0),
        input = new Uint8Array(length).fill(7)

      let transported

      const aes = bridge(
          'aes',
          'AES',
          (success, _reject, _service, method, args) => {
            assert.equal(method, action)
            transported = args
            assert.equal(args[2].byteLength, length)
            success(
              new ArrayBuffer(size + (action === 'encryptBytes' ? 81 : 0))
            )
          }
        ),
        result = await aes[action]({ key, keyHmac: mac, data: input })

      assert.equal(
        result.byteLength,
        size + (action === 'encryptBytes' ? 81 : 0)
      )
      for (const bytes of transported)
        assert.ok(new Uint8Array(bytes).every((byte) => byte === 0))

      assert.ok(input.every((byte) => byte === 7))
      assert.equal(key[0], 3)
      assert.equal(mac[0], 5)
    })
  }

  test(`AES ${action} rejects invalid binary types/keys and oversized data before dispatch`, async () => {
    const aes = bridge('aes', 'AES', () =>
        assert.fail('unexpected native dispatch')
      ),
      key = new Uint8Array(32)

    for (const bad of [
      null,
      'secret',
      [],
      new Uint16Array(32),
      new Uint8Array(31),
      new Uint8Array(33)
    ]) {
      await assert.rejects(
        aes[action]({ key: bad, keyHmac: key, data: new Uint8Array(81) })
      )
      await assert.rejects(
        aes[action]({ key, keyHmac: bad, data: new Uint8Array(81) })
      )
    }

    for (const bad of [
      null,
      '',
      [],
      new Uint16Array(81),
      new Uint8Array(action === 'encryptBytes' ? 65537 : 65618)
    ]) {
      await assert.rejects(aes[action]({ key, keyHmac: key, data: bad }))
    }
  })

  test(`AES ${action} retains snapshots during async native work and clears on sync dispatch throw`, async () => {
    const key = new Uint8Array(32).fill(4)

    let finish, transported

    const aes = bridge(
        'aes',
        'AES',
        (success, _reject, _service, _method, args) => {
          finish = success
          transported = args
        }
      ),
      operation = aes[action]({
        key,
        keyHmac: key,
        data: new Uint8Array(81).fill(7)
      })

    assert.equal(new Uint8Array(transported[0])[0], 4)
    assert.equal(new Uint8Array(transported[2])[0], 7)
    finish(new ArrayBuffer(action === 'encryptBytes' ? 162 : 0))
    await operation
    for (const bytes of transported)
      assert.ok(new Uint8Array(bytes).every((byte) => byte === 0))

    const failure = bridge(
      'aes',
      'AES',
      (_success, _reject, _service, _method, args) => {
        transported = args
        throw new Error('dispatch')
      }
    )

    await assert.rejects(
      failure[action]({ key, keyHmac: key, data: new Uint8Array(81) })
    )
    for (const bytes of transported)
      assert.ok(new Uint8Array(bytes).every((byte) => byte === 0))

    assert.equal(key[0], 4)
  })
}

for (const action of ['sealRecord', 'openRecord']) {
  const seal = action === 'sealRecord'

  test(`AES ${action} sends [{profile}, secret, info, data], snapshots visible bytes and wipes after settlement`, async () => {
    const backing = new Uint8Array(64).fill(3),
      info = new Uint8Array(5).fill(8),
      data = new Uint8Array(seal ? 10 : 60).fill(7)

    let transported

    const aes = bridge(
        'aes',
        'AES',
        (success, _reject, service, method, args) => {
          assert.equal(service, 'AES')
          assert.equal(method, action)
          transported = args
          assert.deepEqual({ ...args[0] }, { profile: 2 })
          assert.deepEqual(
            Array.from(args.slice(1), (value) => value.byteLength),
            [16, 5, data.byteLength]
          )
          assert.equal(new Uint8Array(args[1])[0], 3)
          success(new ArrayBuffer(seal ? 60 : 10))
        }
      ),
      output = await aes[action]({
        profile: 2,
        secret: backing.subarray(8, 24),
        info,
        data
      })

    assert.equal(output.byteLength, seal ? 60 : 10)
    for (const value of transported.slice(1))
      assert.ok(new Uint8Array(value).every((byte) => byte === 0))

    assert.ok(backing.every((byte) => byte === 3))
    assert.ok(info.every((byte) => byte === 8))
    assert.ok(data.every((byte) => byte === 7))
  })

  test(`AES ${action} rejects bad profile and out-of-range inputs before any native call`, async () => {
    let calls = 0

    const aes = bridge('aes', 'AES', () => {
        calls++
      }),
      secret = new Uint8Array(16),
      info = new Uint8Array(1),
      data = new Uint8Array(seal ? 1 : 50)

    for (const options of [
      { profile: 1, secret, info, data },
      { profile: 4, secret, info, data },
      { profile: 2, secret: new Uint8Array(0), info, data },
      { profile: 2, secret, info: new Uint8Array(65537), data },
      {
        profile: 2,
        secret,
        info,
        data: new Uint8Array(seal ? 1048577 : 49)
      }
    ])
      await assert.rejects(aes[action](options), invalid)

    assert.equal(calls, 0)
  })

  test(`AES ${action} fails closed for a malformed native result and wipes transport copies`, async () => {
    for (const output of [null, 3, new ArrayBuffer(2)]) {
      let transported

      const aes = bridge(
        'aes',
        'AES',
        (success, _reject, _service, _method, args) => {
          transported = args
          success(output)
        }
      )

      await assert.rejects(
        aes[action]({
          profile: 3,
          secret: new Uint8Array(16).fill(1),
          info: new Uint8Array(1),
          data: new Uint8Array(seal ? 4 : 60).fill(2)
        })
      )
      for (const value of transported.slice(1))
        assert.ok(new Uint8Array(value).every((byte) => byte === 0))
    }
  })

  test(`AES ${action} forwards native rejection codes unchanged`, async () => {
    const aes = bridge('aes', 'AES', (_success, reject) =>
      reject({ code: 'AUTHENTICATION_FAILED', message: 'tag' })
    )

    await assert.rejects(
      aes[action]({
        profile: 2,
        secret: new Uint8Array(16),
        info: new Uint8Array(1),
        data: new Uint8Array(seal ? 4 : 60)
      }),
      { code: 'AUTHENTICATION_FAILED' }
    )
  })
}
