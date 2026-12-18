CREATE TABLE IF NOT EXISTS reports (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  client TEXT NOT NULL,
  event_id TEXT NOT NULL,
  received INTEGER NOT NULL,
  payload TEXT NOT NULL,
  UNIQUE(client, event_id)
);
CREATE INDEX IF NOT EXISTS reports_client ON reports(client, seq);
CREATE INDEX IF NOT EXISTS reports_received ON reports(received);
