package main

import (
	"context"
	"database/sql"
	"flag"
	"log"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	var (
		databaseURL = flag.String("database-url", "", "PostgreSQL DSN")
		username    = flag.String("username", "", "Username to promote")
		role        = flag.String("role", string(userkit.RoleSuperAdmin), "Role to assign")
	)
	flag.Parse()

	if *databaseURL == "" {
		log.Fatal("database-url is required")
	}
	if *username == "" {
		log.Fatal("username is required")
	}

	db, err := sql.Open("pgx", *databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	repo := postgres.New(db)
	svc, err := userkit.NewService(repo, userkit.Config{
		JWTSecret: "demo-bootstrap-secret",
		JWTIssuer: "userkit-rbac-demo-bootstrap",
	})
	if err != nil {
		log.Fatal(err)
	}

	record, err := repo.GetUserByUsername(context.Background(), *username)
	if err != nil {
		log.Fatal(err)
	}

	if err := svc.AssignRole(context.Background(), userkit.AssignRoleInput{
		UserID: record.ID,
		Role:   userkit.RoleName(*role),
	}); err != nil {
		log.Fatal(err)
	}

	log.Printf("assigned role %q to user %q (%s)", *role, record.Username, record.ID)
}
