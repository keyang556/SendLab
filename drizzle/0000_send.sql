CREATE TABLE IF NOT EXISTS transfers (
  id TEXT PRIMARY KEY, size INTEGER NOT NULL CHECK(size > 0 AND size <= 26215424),
  created INTEGER NOT NULL, expires INTEGER NOT NULL,
  remaining INTEGER NOT NULL CHECK(remaining >= 0), proof TEXT NOT NULL,
  delete_hash TEXT NOT NULL, salt TEXT NOT NULL, password INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','ready','deleting'))
);
CREATE INDEX IF NOT EXISTS transfer_expiry ON transfers(expires,state);
CREATE TABLE IF NOT EXISTS daily (day INTEGER PRIMARY KEY, uploads INTEGER NOT NULL DEFAULT 0);
CREATE TRIGGER IF NOT EXISTS reserve_transfer BEFORE INSERT ON transfers BEGIN
  SELECT CASE WHEN (SELECT COALESCE(SUM(size),0) FROM transfers) + NEW.size > 2147483648 THEN RAISE(ABORT,'capacity') END;
  SELECT CASE WHEN (SELECT COUNT(*) FROM transfers) >= 100 THEN RAISE(ABORT,'capacity') END;
  SELECT CASE WHEN COALESCE((SELECT uploads FROM daily WHERE day = CAST(NEW.created / 86400000 AS INTEGER)),0) >= 40 THEN RAISE(ABORT,'daily_limit') END;
END;
CREATE TRIGGER IF NOT EXISTS count_transfer AFTER INSERT ON transfers BEGIN
  INSERT INTO daily(day,uploads) VALUES(CAST(NEW.created / 86400000 AS INTEGER),1)
    ON CONFLICT(day) DO UPDATE SET uploads=uploads+1;
END;
