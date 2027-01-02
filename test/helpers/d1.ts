import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

type SqlValue = string | number | bigint | null | Uint8Array;

function normalizeParams(params: unknown[]): SqlValue[] {
	return params.map(value => {
		if (value === undefined) return null;
		if (typeof value === "boolean") return value ? 1 : 0;
		return value as SqlValue;
	});
}

function plainRow(row: unknown): Record<string, unknown> | null {
	if (!row) return null;
	return { ...(row as Record<string, unknown>) };
}

class LocalPreparedStatement {
	constructor(
		private readonly db: DatabaseSync,
		readonly sql: string,
		readonly params: SqlValue[] = []
	) {}

	bind(...values: unknown[]) {
		return new LocalPreparedStatement(this.db, this.sql, normalizeParams(values));
	}

	async first<T = unknown>(column?: string): Promise<T | null> {
		const statement = this.db.prepare(this.sql);
		const row = plainRow(statement.get(...this.params));
		if (!row) return null;
		if (column) return (row[column] ?? null) as T;
		return row as T;
	}

	async run() {
		const result = this.db.prepare(this.sql).run(...this.params);
		const changes = Number(result.changes);
		return {
			success: true,
			results: [],
			meta: {
				changes,
				last_row_id: Number(result.lastInsertRowid),
				duration: 0,
				rows_read: 0,
				rows_written: changes,
				changed_db: changes > 0,
				size_after: 0
			}
		};
	}

	async all<T = unknown>() {
		const rows = this.db.prepare(this.sql).all(...this.params).map(row => plainRow(row));
		return {
			success: true,
			results: rows as T[],
			meta: {
				changes: 0,
				last_row_id: 0,
				duration: 0,
				rows_read: rows.length,
				rows_written: 0,
				changed_db: false,
				size_after: 0
			}
		};
	}

	async raw<T = unknown[]>() {
		const rows = this.db.prepare(this.sql).all(...this.params);
		return rows.map(row => Object.values(row as Record<string, unknown>)) as T[];
	}
}

export class LocalD1 {
	private readonly db: DatabaseSync;

	constructor(applyMigrations = true) {
		this.db = new DatabaseSync(":memory:");
		this.db.exec("PRAGMA foreign_keys = ON;");
		if (applyMigrations) {
			const migrationsDirectory = join(process.cwd(), "migrations");
			for (const file of readdirSync(migrationsDirectory).filter(name => name.endsWith(".sql")).sort()) {
				this.db.exec(readFileSync(join(migrationsDirectory, file), "utf8"));
			}
			this.db.exec("PRAGMA foreign_keys = ON;");
		}
	}

	prepare(sql: string) {
		return new LocalPreparedStatement(this.db, sql);
	}

	async batch(statements: LocalPreparedStatement[]) {
		this.db.exec("BEGIN");
		try {
			const results = [];
			for (const statement of statements) {
				if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(statement.sql) || /\bRETURNING\b/i.test(statement.sql)) {
					results.push(await statement.all());
				} else {
					results.push(await statement.run());
				}
			}
			this.db.exec("COMMIT");
			return results;
		} catch (error) {
			this.db.exec("ROLLBACK");
			throw error;
		}
	}

	async exec(sql: string) {
		this.db.exec(sql);
		return { count: 0, duration: 0 };
	}

	close() {
		this.db.close();
	}

	query<T = Record<string, unknown>>(sql: string, ...params: unknown[]): T[] {
		return this.db.prepare(sql).all(...normalizeParams(params)).map(row => plainRow(row)) as T[];
	}

	execute(sql: string, ...params: unknown[]) {
		this.db.prepare(sql).run(...normalizeParams(params));
	}
}
