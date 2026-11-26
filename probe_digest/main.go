package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"benchci/internal/catalog"
)

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("read:", err)
		os.Exit(1)
	}
	canon, err := catalog.CanonicalJSON(raw)
	if err != nil {
		fmt.Println("canonical:", err)
		os.Exit(1)
	}
	sum := sha256.Sum256(canon)
	fmt.Println(hex.EncodeToString(sum[:]))
}
