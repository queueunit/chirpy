package auth

import (
	"log"
	"github.com/alexedwards/argon2id"
)

func CheckPasswordHash(password, hash string) (bool, error) {

	match, err := argon2id.ComparePasswordAndHash(password, hash)
	if err != nil {
		log.Fatal(err)
	}

	return match, nil
}
