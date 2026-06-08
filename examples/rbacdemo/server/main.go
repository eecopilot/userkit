package main

import (
	"database/sql"
	"flag"
	"log"
	"time"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/ginadapter"
	"github.com/eecopilot/userkit/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	var (
		addr        = flag.String("addr", ":8080", "HTTP listen address")
		databaseURL = flag.String("database-url", "", "PostgreSQL DSN")
		jwtSecret   = flag.String("jwt-secret", "", "JWT signing secret")
		jwtIssuer   = flag.String("jwt-issuer", "userkit-rbac-demo", "JWT issuer")
	)
	flag.Parse()

	if *databaseURL == "" {
		log.Fatal("database-url is required")
	}
	if *jwtSecret == "" {
		log.Fatal("jwt-secret is required")
	}

	db, err := sql.Open("pgx", *databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	svc, err := userkit.NewService(postgres.New(db), userkit.Config{
		JWTSecret: *jwtSecret,
		JWTIssuer: *jwtIssuer,
		TokenTTL:  24 * time.Hour,
	})
	if err != nil {
		log.Fatal(err)
	}

	router := ginadapter.New(svc).Routes()
	log.Printf("userkit RBAC demo listening on %s", *addr)
	log.Fatal(router.Run(*addr))
}
