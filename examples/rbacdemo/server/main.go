package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"time"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/ginadapter"
	"github.com/eecopilot/userkit/postgres"
	"github.com/eecopilot/userkit/sqlite"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	var (
		addr        = flag.String("addr", ":8080", "HTTP listen address")
		driver      = flag.String("driver", "postgres", "storage driver: postgres or sqlite")
		databaseURL = flag.String("database-url", "", "PostgreSQL DSN (driver=postgres)")
		sqlitePath  = flag.String("sqlite-path", "userkit.db", "SQLite database file path (driver=sqlite)")
		jwtSecret   = flag.String("jwt-secret", "", "JWT signing secret")
		jwtIssuer   = flag.String("jwt-issuer", "userkit-rbac-demo", "JWT issuer")
	)
	flag.Parse()

	if *jwtSecret == "" {
		log.Fatal("jwt-secret is required")
	}

	repo, closeFn, err := newRepository(*driver, *databaseURL, *sqlitePath)
	if err != nil {
		log.Fatal(err)
	}
	defer closeFn()

	svc, err := userkit.NewService(repo, userkit.Config{
		JWTSecret: *jwtSecret,
		JWTIssuer: *jwtIssuer,
		TokenTTL:  24 * time.Hour,
	})
	if err != nil {
		log.Fatal(err)
	}

	router := ginadapter.New(svc).Routes()
	log.Printf("userkit RBAC demo (driver=%s) listening on %s", *driver, *addr)
	log.Fatal(router.Run(*addr))
}

// newRepository builds the userkit.Repository for the selected driver. It
// returns a close function so main can release the underlying connection.
func newRepository(driver, databaseURL, sqlitePath string) (userkit.Repository, func(), error) {
	switch driver {
	case "postgres":
		if databaseURL == "" {
			log.Fatal("database-url is required when driver=postgres")
		}
		db, err := sql.Open("pgx", databaseURL)
		if err != nil {
			return nil, nil, err
		}
		return postgres.New(db), func() { db.Close() }, nil
	case "sqlite":
		// sqlite.Open applies the embedded migrations, so the demo works
		// against a fresh file with no manual migration step.
		db, err := sqlite.Open(context.Background(), sqlitePath)
		if err != nil {
			return nil, nil, err
		}
		return sqlite.New(db), func() { db.Close() }, nil
	default:
		log.Fatalf("unknown driver %q (want postgres or sqlite)", driver)
		return nil, nil, nil
	}
}
