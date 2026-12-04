package signature

import "testing"

func TestMatchKnown(t *testing.T) {
	cases := map[string]string{
		"You have an error in your SQL syntax near":                        "MySQL",
		"Warning: pg_query(): query failed":                                "PostgreSQL",
		"Unclosed quotation mark after the character string":               "Microsoft SQL Server",
		"ORA-01756: quoted string not properly terminated":                 "Oracle",
		"SQLite error: unrecognized token: \"'\"":                          "SQLite",
		"DB2 SQL error: SQLCODE=-104, SQLSTATE=42601":                      "IBM Db2",
		"check the manual that corresponds to your MariaDB server version": "MySQL",
	}
	for body, want := range cases {
		if got := Match(body); got != want {
			t.Fatalf("body %q: want %s, got %s", body, want, got)
		}
	}
}

func TestMatchClean(t *testing.T) {
	if got := Match("<html><body>welcome</body></html>"); got != "" {
		t.Fatalf("want empty, got %s", got)
	}
}
