package signature

import "regexp"

type Database struct {
	Name     string
	patterns []*regexp.Regexp
}

var databases = build()

func build() []Database {
	groups := map[string][]string{
		"MySQL": {
			`SQL syntax.*MySQL`,
			`check the manual that corresponds to your (?:MySQL|MariaDB) server version`,
			`com\.mysql\.jdbc`,
			`MySQLSyntaxErrorException`,
			`valid MySQL result`,
			`Unknown column '[^']+' in 'field list'`,
			`MariaDB server version for the right syntax`,
			`You have an error in your SQL syntax`,
		},
		"PostgreSQL": {
			`PostgreSQL.*ERROR`,
			`pg_query\(\)`,
			`PSQLException`,
			`unterminated quoted string at or near`,
			`syntax error at or near`,
			`invalid input syntax for (?:type |integer)`,
			`org\.postgresql\.util\.PSQLException`,
		},
		"Microsoft SQL Server": {
			`Microsoft SQL (?:Server|Native Client)`,
			`ODBC SQL Server Driver`,
			`SQLServerException`,
			`Unclosed quotation mark after the character string`,
			`Incorrect syntax near`,
			`System\.Data\.SqlClient\.SqlException`,
			`Conversion failed when converting`,
		},
		"Oracle": {
			`ORA-[0-9]{5}`,
			`Oracle error`,
			`quoted string not properly terminated`,
			`OracleException`,
			`PLS-[0-9]{5}`,
			`oracle\.jdbc`,
		},
		"SQLite": {
			`SQLite/JDBCDriver`,
			`SQLiteException`,
			`sqlite3\.OperationalError`,
			`\[SQLITE_ERROR\]`,
			`unrecognized token:`,
			`SQL logic error`,
			`near ".+": syntax error`,
		},
		"IBM Db2": {
			`CLI Driver.*DB2`,
			`DB2 SQL error`,
			`SQLCODE[=: -]`,
			`com\.ibm\.db2\.jcc`,
		},
	}
	var out []Database
	for _, name := range []string{"MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle", "SQLite", "IBM Db2"} {
		var compiled []*regexp.Regexp
		for _, pattern := range groups[name] {
			compiled = append(compiled, regexp.MustCompile(pattern))
		}
		out = append(out, Database{Name: name, patterns: compiled})
	}
	return out
}

func Match(body string) string {
	for _, database := range databases {
		for _, pattern := range database.patterns {
			if pattern.MatchString(body) {
				return database.Name
			}
		}
	}
	return ""
}
