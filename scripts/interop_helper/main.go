package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/ghazali/epassh/internal/crypto"
)

// Helper binary invoked by scripts/interop-php-test.php to prove byte-for-byte
// compatibility between Go (epassh) and PHP (laravel-hybrid-crypto / ePass-package).
func main() {
	op := flag.String("op", "", "genkey|encrypt|decrypt")
	algo := flag.String("algo", "p256", "p256|mlkem768")
	seed := flag.String("seed", "", "base64 private seed")
	pub := flag.String("pub", "", "base64 receiver public key")
	salt := flag.String("salt", "", "salt")
	inJSON := flag.String("json", "", "JSON input (or stdin if empty)")
	flag.Parse()

	jsonInput := strings.TrimSpace(*inJSON)
	if jsonInput == "" && (*op == "encrypt" || *op == "decrypt") {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		jsonInput = strings.TrimSpace(string(raw))
	}

	switch *op {
	case "genkey":
		kp, err := crypto.GenerateSessionKeyPair(*algo == "mlkem768")
		if err != nil {
			log.Fatal(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
			"algorithm":  kp.Algorithm,
			"public_key": kp.PublicKeyB64,
			"seed":       kp.ExportSeedB64(),
		})
	case "encrypt":
		var payload any
		if err := json.Unmarshal([]byte(jsonInput), &payload); err != nil {
			log.Fatal(err)
		}
		env, err := crypto.EncryptForPublicKey(payload, *salt, *pub)
		if err != nil {
			log.Fatal(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(env)
	case "decrypt":
		var env crypto.EncryptedEnvelope
		if err := json.Unmarshal([]byte(jsonInput), &env); err != nil {
			log.Fatal(err)
		}
		kp, err := crypto.RestoreSessionKeyPair(*algo, *seed)
		if err != nil {
			log.Fatal(err)
		}
		plain, err := crypto.DecryptWithSessionKey(&env, *salt, kp)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(string(plain))
	default:
		log.Fatalf("unknown op %q", *op)
	}
}
