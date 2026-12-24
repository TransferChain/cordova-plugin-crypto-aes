package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

type vector struct {
	Key      string `json:"key"`
	KeyHmac  string `json:"keyHmac"`
	IV       string `json:"iv"`
	Data     string `json:"data"`
	Envelope string `json:"envelope"`
}

func run() error {
	write := flag.Bool("write", false, "Regenerate deterministic Go reference vectors")
	flag.Parse()
	var vectors []vector
	for _, size := range []int{16, 24, 32} {
		for _, length := range []int{0, 1, 17, 32} {
			key := bytes.Repeat([]byte{byte(size)}, size)
			keyHmac := bytes.Repeat([]byte{0x42}, 129)
			iv := bytes.Repeat([]byte{0x13}, aes.BlockSize)
			data := bytes.Repeat([]byte{0x57}, length)
			block, err := aes.NewCipher(key)
			if err != nil {
				return err
			}
			envelope := make([]byte, 1+aes.BlockSize+length+sha512.Size)
			envelope[0] = 1
			copy(envelope[1:], iv)
			cipher.NewCTR(block, iv).XORKeyStream(envelope[17:17+length], data)
			mac := hmac.New(sha512.New, keyHmac)
			mac.Write(envelope[1 : 17+length])
			copy(envelope[17+length:], mac.Sum(nil))
			vectors = append(vectors, vector{
				Key: hex.EncodeToString(key), KeyHmac: hex.EncodeToString(keyHmac),
				IV: hex.EncodeToString(iv), Data: hex.EncodeToString(data),
				Envelope: hex.EncodeToString(envelope),
			})
		}
	}
	var memory []vector
	for _, length := range []int{0, 1, 15, 16, 17, 63, 64, 65, 257} {
		key := bytes.Repeat([]byte{0x27}, 32)
		keyHmac := bytes.Repeat([]byte{0x65}, 32)
		iv := bytes.Repeat([]byte{0x31}, 16)
		data := make([]byte, length)
		for index := range data {
			data[index] = byte(index*37 + 19)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		envelope := make([]byte, length+81)
		envelope[0] = 1
		copy(envelope[1:], iv)
		cipher.NewCTR(block, iv).XORKeyStream(envelope[17:17+length], data)
		mac := hmac.New(sha512.New, keyHmac)
		mac.Write(envelope[1 : 17+length])
		copy(envelope[17+length:], mac.Sum(nil))
		memory = append(memory, vector{Key: hex.EncodeToString(key), KeyHmac: hex.EncodeToString(keyHmac),
			IV: hex.EncodeToString(iv), Data: hex.EncodeToString(data), Envelope: hex.EncodeToString(envelope)})
	}
	_, source, _, _ := runtime.Caller(0)
	for name, values := range map[string][]vector{
		"aes-ctr-hmac-vectors.json":        vectors,
		"aes-ctr-hmac-memory-vectors.json": memory,
	} {
		encoded, err := json.MarshalIndent(values, "", "  ")
		if err != nil {
			return err
		}
		encoded = append(encoded, '\n')
		path := filepath.Join(filepath.Dir(source), "../fixtures", name)
		if *write {
			if err := os.WriteFile(path, encoded, 0644); err != nil {
				return err
			}
			continue
		}
		existing, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, encoded) {
			return fmt.Errorf("%s differs from Go reference", name)
		}
	}

	fmt.Printf("PASS: %d Go AES-CTR/HMAC-SHA512 reference vectors\n", len(vectors)+len(memory))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
