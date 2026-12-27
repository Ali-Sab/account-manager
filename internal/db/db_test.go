package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// TestOpen_PragmasOnEveryConnection checks that busy_timeout and foreign_keys
// are set on every pooled connection, not only on the one the DSN's initial
// pragma Exec happened to reach.
func TestOpen_PragmasOnEveryConnection(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "pragmas.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	// Hold four connections at once so the pool must open four distinct ones.
	conns := make([]*sql.Conn, 0, 4)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 4; i++ {
		conn, err := d.Conn(context.Background())
		if err != nil {
			t.Fatalf("Conn #%d: %v", i+1, err)
		}
		conns = append(conns, conn)
	}

	for i, conn := range conns {
		var busyTimeout int
		if err := conn.QueryRowContext(context.Background(), "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
			t.Fatalf("conn #%d PRAGMA busy_timeout: %v", i+1, err)
		}
		if busyTimeout != 5000 {
			t.Errorf("conn #%d busy_timeout = %d, want 5000", i+1, busyTimeout)
		}
		var foreignKeys int
		if err := conn.QueryRowContext(context.Background(), "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
			t.Fatalf("conn #%d PRAGMA foreign_keys: %v", i+1, err)
		}
		if foreignKeys != 1 {
			t.Errorf("conn #%d foreign_keys = %d, want 1", i+1, foreignKeys)
		}
	}
}
