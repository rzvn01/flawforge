// Package pgtest gives the tests of a package a database of their own on the server in TEST_DATABASE_URL. The locks of
// FlawForge hold for a whole database, so tests of two packages at the same time would wait for each other's readers.
package pgtest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
)

var name string

// Address returns the address of the database, or nothing without TEST_DATABASE_URL.
var Address = sync.OnceValue(func() string {
	address := os.Getenv("TEST_DATABASE_URL")
	u, err := url.Parse(address)
	if err != nil || address == "" {
		return address
	}
	own := "ff_test_" + strings.ToLower(rand.Text())
	if err := run(address, "CREATE DATABASE "+own); err != nil {
		panic("The tests cannot make a database of their own: " + err.Error())
	}
	name, u.Path = own, "/"+own
	return u.String()
})

// Drop removes the database again. It is for TestMain.
func Drop() {
	if name != "" {
		_ = run(os.Getenv("TEST_DATABASE_URL"), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	}
}

func run(address, statement string) error {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, address)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, statement)
	return err
}

// Role is a name for a role that only this test makes and removes. Roles are those of the whole server, where the same test can
// run for another copy of the code at the same time.
func Role() string { return "ff_role_" + strings.ToLower(rand.Text()) }
