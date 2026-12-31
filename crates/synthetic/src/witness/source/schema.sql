CREATE TABLE source_identity(slot INTEGER PRIMARY KEY CHECK(slot=1), pin TEXT NOT NULL);
CREATE TRIGGER source_fixed BEFORE UPDATE ON source_identity BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER source_keep BEFORE DELETE ON source_identity BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TRIGGER source_once BEFORE INSERT ON source_identity WHEN EXISTS(SELECT 1 FROM source_identity)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;

CREATE TABLE source_events(
    seq INTEGER PRIMARY KEY CHECK(seq>0), body BLOB NOT NULL,
    tick INTEGER NOT NULL CHECK(tick>=0), head TEXT NOT NULL, link TEXT NOT NULL
);
CREATE TRIGGER source_permanent BEFORE DELETE ON source_events BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TRIGGER source_immutable BEFORE UPDATE ON source_events BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER source_unique BEFORE INSERT ON source_events
WHEN EXISTS(SELECT 1 FROM source_events WHERE seq=NEW.seq)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
