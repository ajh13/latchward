CREATE TABLE transport(
    position INTEGER PRIMARY KEY CHECK(position>0),
    record BLOB NOT NULL, link TEXT NOT NULL
);
CREATE TRIGGER transport_permanent BEFORE DELETE ON transport BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TRIGGER transport_immutable BEFORE UPDATE ON transport BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER transport_unique BEFORE INSERT ON transport
WHEN EXISTS(SELECT 1 FROM transport WHERE position=NEW.position)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
