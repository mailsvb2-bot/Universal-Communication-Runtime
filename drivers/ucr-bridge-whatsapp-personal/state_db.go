package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
)

type sqliteSerializer interface {
	Serialize() ([]byte, error)
}

type sqliteDeserializer interface {
	Deserialize([]byte) error
}

func memorySQLiteDSN(logicalPath string) string {
	sum := sha256.Sum256([]byte(logicalPath))
	return fmt.Sprintf("file:ucrwa-%s?mode=memory&cache=shared&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", hex.EncodeToString(sum[:16]))
}

func serializeSQLiteDB(db *sql.DB) ([]byte, error) {
	if db == nil {
		return nil, errors.New("sqlite db is nil")
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var raw []byte
	err = conn.Raw(func(driverConn any) error {
		serializer, ok := driverConn.(sqliteSerializer)
		if !ok {
			return errors.New("sqlite driver does not support serialize")
		}
		var serErr error
		raw, serErr = serializer.Serialize()
		return serErr
	})
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("sqlite serialize returned empty snapshot")
	}
	return raw, nil
}

func deserializeSQLiteDB(db *sql.DB, raw []byte) error {
	if db == nil {
		return errors.New("sqlite db is nil")
	}
	if len(raw) == 0 {
		return errors.New("empty sqlite snapshot")
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(driverConn any) error {
		deserializer, ok := driverConn.(sqliteDeserializer)
		if !ok {
			return errors.New("sqlite driver does not support deserialize")
		}
		return deserializer.Deserialize(raw)
	})
}
