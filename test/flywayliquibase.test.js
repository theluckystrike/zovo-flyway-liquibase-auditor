'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseFlywayLiquibaseConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/flywayliquibase');
const { FlywayLiquibaseViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleFlyway = fs.readFileSync(path.join(__dirname, '..', 'samples', 'flyway.conf'), 'utf8');
const sampleChangelog = fs.readFileSync(path.join(__dirname, '..', 'samples', 'db.changelog-master.xml'), 'utf8');

describe('Flyway & Liquibase Auditor parser and security checks', () => {
  it('parses sample flyway.conf with dialect, settings and security findings', () => {
    const parsed = parseFlywayLiquibaseConfig(sampleFlyway, 'flyway.conf');
    assert.equal(parsed.meta.format, 'Flyway Conf');
    assert.equal(parsed.meta.dialect, 'PostgreSQL');
    assert.equal(parsed.meta.cleanDisabled, 'false');
    assert.equal(parsed.stats.settingCount, 8);
    assert.ok(parsed.stats.findingErrors >= 3);
    assert.ok(parsed.stats.findingWarnings >= 3);
  });

  it('flags hardcoded credential, cleanDisabled=false, insecure JDBC TLS, outOfOrder and local path', () => {
    const parsed = parseFlywayLiquibaseConfig(sampleFlyway, 'flyway.conf');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('mig-hardcoded-credential'));
    assert.ok(rules.has('mig-clean-enabled'));
    assert.ok(rules.has('mig-insecure-jdbc-tls'));
    assert.ok(rules.has('mig-out-of-order'));
    assert.ok(rules.has('mig-hardcoded-abs-path'));
  });

  it('parses sample db.changelog-master.xml and flags destructive dropTable without rollback and runAlways', () => {
    const parsed = parseFlywayLiquibaseConfig(sampleChangelog, 'db.changelog-master.xml');
    assert.equal(parsed.meta.format, 'Liquibase XML Changelog');
    assert.equal(parsed.stats.changesetCount, 2);
    assert.equal(parsed.stats.includeCount, 1);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('mig-destructive-sql'));
    assert.ok(rules.has('mig-run-always'));
  });

  it('parses liquibase.properties with MySQL useSSL=false and hardcoded password', () => {
    const props = [
      'url=jdbc:mysql://db.internal:3306/app?useSSL=false',
      'username=app_migrator',
      'password=plain-text-secret',
      'changeLogFile=db/changelog/db.changelog-master.yaml',
    ].join('\n');
    const parsed = parseFlywayLiquibaseConfig(props, 'liquibase.properties');
    assert.equal(parsed.meta.format, 'Liquibase Properties');
    assert.equal(parsed.meta.dialect, 'MySQL');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('mig-hardcoded-credential'));
    assert.ok(rules.has('mig-insecure-jdbc-tls'));
  });

  it('reports zero findings on strict flyway.conf', () => {
    const clean = [
      'flyway.url=jdbc:postgresql://prod-db.internal:5432/app?sslmode=verify-full',
      'flyway.user=${FLYWAY_USER}',
      'flyway.password=${FLYWAY_PASSWORD}',
      'flyway.cleanDisabled=true',
      'flyway.outOfOrder=false',
      'flyway.validateOnMigrate=true',
    ].join('\n');
    const parsed = parseFlywayLiquibaseConfig(clean, 'flyway.conf');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseFlywayLiquibaseConfig(sampleFlyway, 'flyway.conf');
    const vm = new FlywayLiquibaseViewModel(parsed, 'flyway.conf', sampleFlyway.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount <= vm.totalCount());
    const tCount = vm.setFilter({ text: 'cleanDisabled' });
    assert.equal(tCount, 1);
    const page = vm.rows(0, 5);
    assert.ok(page.length >= 1);
    const detail = vm.detail(page[0].index);
    assert.ok(detail && detail.name);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const p1 = parseFlywayLiquibaseConfig(sampleFlyway, 'flyway.conf');
    const p2 = parseFlywayLiquibaseConfig(sampleChangelog, 'db.changelog-master.xml');
    const audit = buildAuditMarkdown([{ fileName: 'flyway.conf', parsed: p1 }]);
    assert.ok(audit.includes('Database Migration Security & Rollback Audit'));
    const diff = buildDiffMarkdown('flyway.conf', p1, 'db.changelog-master.xml', p2);
    assert.ok(diff.includes('Database Migration Config Diff'));
    const invMd = buildInventoryMarkdown(p1, 'flyway.conf');
    assert.ok(invMd.includes('Database Migration Inventory'));
    const invCsv = buildInventoryCsv(p1);
    assert.ok(invCsv.startsWith('name,scope,kind,value,security,risk,line\n'));
  });

  it('produces strict CSP in editorHtml', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'flyway.conf', nonce: 'abc123' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://x', 'abc123').includes("script-src 'nonce-abc123'"));
  });
});
