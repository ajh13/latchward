CREATE TABLE custody(
    number INTEGER PRIMARY KEY, digest TEXT UNIQUE NOT NULL, challenge TEXT UNIQUE NOT NULL,
    request BLOB NOT NULL, receipt BLOB NOT NULL
);
CREATE TABLE ingress(
    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, result TEXT NOT NULL, batch TEXT
);
CREATE TRIGGER custody_immutable BEFORE UPDATE ON custody BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER custody_permanent BEFORE DELETE ON custody BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TRIGGER ingress_immutable BEFORE UPDATE ON ingress BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER ingress_permanent BEFORE DELETE ON ingress BEGIN SELECT RAISE(ABORT,'permanent'); END;
-- REPLACE can delete a conflicting row without invoking delete triggers.
CREATE TRIGGER custody_unique BEFORE INSERT ON custody
WHEN EXISTS(SELECT 1 FROM custody WHERE number=NEW.number OR digest=NEW.digest OR challenge=NEW.challenge)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
CREATE TRIGGER ingress_unique BEFORE INSERT ON ingress
WHEN EXISTS(SELECT 1 FROM ingress WHERE seq=NEW.seq)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
