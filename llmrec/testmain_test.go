package llmrec

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires the same PostgreSQL advisory lock (7337741002) as the
// agent/db/server/evidence suites. 本包的 TestSideUsageRecordedOnceOnConsumerCancellation
// 在 ARTEX_PG_DSN 非空时会直接 db.Open 并全量重放 schema（巨型隐式事务），
// 与 `go test ./...` 下并发跑的其他包测试互撞曾触发 40P01 deadlock ——
// 持同一把锁恢复「任一时刻只有一个测试二进制写共享 PG」的不变量。
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
