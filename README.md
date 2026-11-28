# Flyway & Liquibase Auditor for VS Code

Inspect `flyway.conf`, `flyway.toml`, `liquibase.properties`, `liquibase.yaml`, `liquibase.yml`, `db.changelog-master.xml`, `db.changelog.xml`, `db.changelog-master.yaml` and `db.changelog.yml` files in VS Code with zero network calls. Database migration configs and changelogs often hide hardcoded database passwords, `flyway.cleanDisabled = false` production wipe hazards, disabled JDBC TLS (`sslmode=disable`, `useSSL=false`), out-of-order migration overrides, destructive `DROP TABLE` changesets without rollbacks, `runAlways="true"` flags and hardcoded local file paths. This extension parses Flyway and Liquibase files statically in plain JavaScript without connecting to a database or cloud service.

![Flyway & Liquibase Auditor showing migration settings, changesets, rollback status and security findings](https://github.com/theluckystrike/zovo-flyway-liquibase-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Flyway config files (`flyway.conf`, `flyway.toml`).
- Liquibase config files (`liquibase.properties`, `liquibase.yaml`, `liquibase.yml`).
- Liquibase changelogs (`db.changelog-master.xml`, `db.changelog.xml`, `db.changelog-master.yaml`, `db.changelog-master.yml`, `db.changelog.yaml`, `db.changelog.yml`).

## The free part

- Summary bar: shows migration format, database dialect, settings count, changeset count, include count and security findings.
- Config table: lists every parsed setting, changeset and include with scope, value, posture and risk status.
- Settings view: lists Flyway and Liquibase connection URLs (with inline secrets redacted), schema lists, clean guards and validation flags.
- Changesets & Includes view: lists Liquibase changeset IDs, authors, rollback coverage and included changelog paths.
- Hygiene & Findings view: flags hardcoded passwords, `cleanDisabled = false`, disabled JDBC TLS, destructive DDL without rollback, XML DTD declarations, `outOfOrder = true`, `validateOnMigrate = false`, `runAlways` or `failOnError="false"` flags, missing rollback blocks and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and rollback audit for one config or a folder, compare two Flyway or Liquibase configs in Markdown, or export Markdown and CSV migration inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-service repositories scatter Flyway environment overrides and Liquibase XML or YAML changelogs across dozens of files. A local auditor surfaces credential leaks, clean-database hazards, disabled TLS flags and missing rollbacks on one screen without touching production databases.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-flyway-liquibase-auditor/](https://vscode.zovo.one/extensions/zovo-flyway-liquibase-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Postgres Schema & SQL Viewer](https://open-vsx.org/extension/zovo/zovo-postgres-schema-viewer), [Postgres & MySQL Config View](https://open-vsx.org/extension/zovo/zovo-postgres-mysql-config-viewer), [Prisma Schema Viewer](https://open-vsx.org/extension/zovo/zovo-prisma-schema-viewer).
