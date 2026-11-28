'use strict';
// Offline static parser and security auditor for Flyway (.conf/.toml) and Liquibase (.properties/.yaml/.xml).
// Zero subprocesses, zero network calls.

const SECRET_KEY_RE = /(password|passwd|secret|apikey|api_key|token|licensekey)/i;
const INSECURE_TLS_RE = /(sslmode=disable|usessl=false|trustservercertificate=true|encrypt=false|verifyservercertificate=false)/i;
const DESTRUCTIVE_DDL_RE = /\b(DROP\s+TABLE|DROP\s+SCHEMA|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b|<dropTable\b|<dropAllForeignKeyConstraints\b/i;
const SCHEMA_MUTATION_RE = /\b(CREATE\s+TABLE|ALTER\s+TABLE|ADD\s+COLUMN|DROP\s+TABLE|TRUNCATE)\b|<(createTable|addColumn|dropTable|modifyDataType|renameTable|sql)\b/i;
const ABS_USER_PATH_RE = /(\/Users\/[^/\s"'<>]+|\/home\/[^/\s"'<>]+|[A-Za-z]:\\Users\\[^\\\s"'<>]+)/;
const DTD_RE = /<!(?:DOCTYPE|ENTITY)\b/i;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.toml')) return 'Flyway TOML';
  if (lower.endsWith('.conf')) return 'Flyway Conf';
  if (lower.endsWith('.properties')) return 'Liquibase Properties';
  if (lower.endsWith('.xml') || /<databaseChangeLog\b/i.test(text)) return 'Liquibase XML Changelog';
  if (lower.includes('changelog')) return 'Liquibase YAML Changelog';
  return 'Liquibase YAML';
}

function detectDialect(text) {
  if (/jdbc:postgresql|postgres/i.test(text)) return 'PostgreSQL';
  if (/jdbc:mysql|mariadb/i.test(text)) return 'MySQL';
  if (/jdbc:sqlserver/i.test(text)) return 'SQL Server';
  if (/jdbc:oracle/i.test(text)) return 'Oracle';
  if (/jdbc:sqlite/i.test(text)) return 'SQLite';
  return 'generic';
}

function redactUrl(val) {
  return String(val || '').replace(/(:\/\/[^:/@\s]+:)([^@\s]+)(@)/g, '$1[REDACTED]$3');
}

function isPlaceholder(v) {
  const s = String(v || '').trim();
  return !s || /^\$\{[^}]+\}$/.test(s) || /^%[A-Za-z0-9_]+%$/.test(s) || /^ENV\(/i.test(s);
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr || '')) !== null) {
    attrs[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return attrs;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function parseFlywayLiquibaseConfig(input, fileName = 'flyway.conf') {
  const rawText = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = rawText.split(/\r?\n/);
  const format = detectFormat(fileName, rawText);

  const meta = {
    format,
    dialect: detectDialect(rawText),
    cleanDisabled: 'default (true)',
    validateOnMigrate: 'default (true)',
  };

  const settings = [];
  const changesets = [];
  const includes = [];
  const findings = [];
  const hygieneItems = [];

  function addFinding(severity, category, rule, target, message, line = 1) {
    findings.push({ severity, category, rule, target, message, line });
    hygieneItems.push({ target, check: rule, status: severity, detail: message, line });
  }

  function checkSetting(key, val, scope, line, raw) {
    const lowKey = key.toLowerCase();
    const lowVal = String(val || '').toLowerCase();
    const displayVal = SECRET_KEY_RE.test(lowKey) ? (isPlaceholder(val) ? val : '[REDACTED]') : redactUrl(val);
    settings.push({ name: key, scope, value: displayVal, rawValue: val, line, raw });

    if (SECRET_KEY_RE.test(lowKey) && !isPlaceholder(val)) {
      addFinding('error', 'Security', 'mig-hardcoded-credential', key, `Setting "${key}" contains a hardcoded secret; use an environment variable placeholder.`, line);
    }
    if (/:\/\/[^:/@\s]+:[^@\s]+@/.test(val) && !/\$\{/.test(val)) {
      addFinding('error', 'Security', 'mig-hardcoded-credential', key, `Connection URL in "${key}" embeds inline credentials.`, line);
    }
    if (INSECURE_TLS_RE.test(val)) {
      addFinding('error', 'Security', 'mig-insecure-jdbc-tls', key, `JDBC URL in "${key}" disables TLS verification (${val.match(INSECURE_TLS_RE)[0]}).`, line);
    }
    if ((lowKey.endsWith('cleandisabled') || lowKey === 'clean_disabled') && lowVal === 'false') {
      meta.cleanDisabled = 'false';
      addFinding('error', 'Security', 'mig-clean-enabled', key, 'cleanDisabled=false permits destructive schema wipe commands against target databases.', line);
    }
    if (lowKey.endsWith('cleanonvalidationerror') && lowVal === 'true') {
      addFinding('error', 'Security', 'mig-clean-enabled', key, 'cleanOnValidationError=true can wipe the database automatically on checksum mismatch.', line);
    }
    if (lowKey.endsWith('outoforder') && lowVal === 'true') {
      addFinding('warning', 'Hygiene', 'mig-out-of-order', key, 'outOfOrder=true allows out-of-sequence migrations and can mask schema drift.', line);
    }
    if (lowKey.endsWith('validateonmigrate') && lowVal === 'false') {
      meta.validateOnMigrate = 'false';
      addFinding('warning', 'Hygiene', 'mig-out-of-order', key, 'validateOnMigrate=false disables checksum verification before applying migrations.', line);
    }
    if (lowKey.endsWith('ignoremigrationpatterns') && val) {
      addFinding('warning', 'Hygiene', 'mig-out-of-order', key, `ignoreMigrationPatterns (${val}) bypasses migration validation checks.`, line);
    }
    if (ABS_USER_PATH_RE.test(val)) {
      addFinding('warning', 'Hygiene', 'mig-hardcoded-abs-path', key, `Setting "${key}" references a local user path (${val}).`, line);
    }
  }

  if (DTD_RE.test(rawText)) {
    const idx = rawText.search(DTD_RE);
    addFinding('error', 'Security', 'mig-xxe-dtd', fileName, 'XML DOCTYPE/ENTITY declaration detected in changelog; disable external DTDs to prevent XXE.', lineNumberAt(rawText, idx));
  }

  if (format === 'Flyway Conf' || format === 'Liquibase Properties') {
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#') || raw.startsWith('!')) continue;
      const sep = raw.indexOf('=');
      if (sep < 0) continue;
      const k = raw.slice(0, sep).trim();
      const v = raw.slice(sep + 1).trim();
      const scope = k.includes('.') ? k.split('.')[0] : 'config';
      checkSetting(k, v, scope, i + 1, raw);
    }
  } else if (format === 'Flyway TOML') {
    let section = 'flyway';
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#')) continue;
      const sec = /^\[([^\]]+)\]$/.exec(raw);
      if (sec) { section = sec[1].trim(); continue; }
      const eq = raw.indexOf('=');
      if (eq < 0) continue;
      const k = raw.slice(0, eq).trim();
      const v = raw.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      checkSetting(`${section}.${k}`, v, section, i + 1, raw);
    }
  } else if (format === 'Liquibase XML Changelog') {
    const incRe = /<(include|includeAll)\b([^>]*?)\/>/gi;
    let im;
    while ((im = incRe.exec(rawText)) !== null) {
      const a = parseXmlAttrs(im[2]);
      const ln = lineNumberAt(rawText, im.index);
      const target = a.file || a.path || 'unknown';
      includes.push({ kind: im[1], target, context: a.context || 'all', line: ln, raw: im[0] });
      if (ABS_USER_PATH_RE.test(target)) {
        addFinding('warning', 'Hygiene', 'mig-hardcoded-abs-path', target, `Changelog include references a hardcoded local user path (${target}).`, ln);
      }
    }

    const csRe = /<changeSet\b([^>]*)>([\s\S]*?)<\/changeSet>/gi;
    let cm;
    while ((cm = csRe.exec(rawText)) !== null) {
      const a = parseXmlAttrs(cm[1]);
      const body = cm[2];
      const ln = lineNumberAt(rawText, cm.index);
      const id = a.id || `line-${ln}`;
      const author = a.author || '';
      const hasRollback = /<rollback\b/i.test(body);
      const runAlways = (a.runAlways || '').toLowerCase() === 'true';
      const failOnError = (a.failOnError || '').toLowerCase() !== 'false';
      const destructive = DESTRUCTIVE_DDL_RE.test(body);
      const mutates = SCHEMA_MUTATION_RE.test(body);
      changesets.push({ id, author: author || 'missing', context: a.context || 'all', hasRollback, runAlways, failOnError, destructive, line: ln, raw: cm[0].slice(0, 420) });

      if (!a.id || !a.author) {
        addFinding('warning', 'Hygiene', 'mig-missing-author-id', id, `Changeset "${id}" is missing required id or author metadata.`, ln);
      }
      if (runAlways) {
        addFinding('warning', 'Hygiene', 'mig-run-always', id, `Changeset "${id}" sets runAlways="true", executing on every deployment.`, ln);
      }
      if (!failOnError) {
        addFinding('warning', 'Hygiene', 'mig-run-always', id, `Changeset "${id}" sets failOnError="false", silently ignoring migration errors.`, ln);
      }
      if (destructive && !hasRollback) {
        addFinding('error', 'Security', 'mig-destructive-sql', id, `Changeset "${id}" runs destructive DDL (DROP/TRUNCATE) without a <rollback> block.`, ln);
      } else if (mutates && !hasRollback) {
        addFinding('warning', 'Hygiene', 'mig-missing-rollback', id, `Changeset "${id}" mutates schema without an explicit <rollback> block.`, ln);
      }
    }
  } else {
    // Liquibase YAML (config or changelog)
    let curCs = null;
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#')) continue;
      const ln = i + 1;
      if (/^-\s*changeSet\s*:/i.test(raw)) {
        if (curCs) changesets.push(curCs);
        curCs = { id: `line-${ln}`, author: 'missing', context: 'all', hasRollback: false, runAlways: false, failOnError: true, destructive: false, mutates: false, line: ln, raw };
        continue;
      }
      if (curCs) {
        curCs.raw += `\n${raw}`;
        const kv = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(raw.replace(/^-\s+/, ''));
        if (kv) {
          const k = kv[1];
          const v = kv[2].replace(/^["']|["']$/g, '').trim();
          if (k === 'id' && v) curCs.id = v;
          else if (k === 'author' && v) curCs.author = v;
          else if (k === 'context' && v) curCs.context = v;
          else if (k === 'runAlways' && v.toLowerCase() === 'true') curCs.runAlways = true;
          else if (k === 'failOnError' && v.toLowerCase() === 'false') curCs.failOnError = false;
          else if (k === 'rollback') curCs.hasRollback = true;
          else if (k === 'dropTable' || DESTRUCTIVE_DDL_RE.test(v)) curCs.destructive = true;
          else if (/^(createTable|addColumn|sql|modifyDataType)$/i.test(k) || SCHEMA_MUTATION_RE.test(v)) curCs.mutates = true;
        }
        continue;
      }
      const kv = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(raw.replace(/^-\s+/, ''));
      if (kv && kv[2]) {
        const k = kv[1];
        const v = kv[2].replace(/^["']|["']$/g, '').trim();
        if (k === 'file' || k === 'path') {
          includes.push({ kind: 'include', target: v, context: 'all', line: ln, raw });
        } else {
          checkSetting(k, v, 'liquibase', ln, raw);
        }
      }
    }
    if (curCs) changesets.push(curCs);
    for (const cs of changesets) {
      if (cs.author === 'missing') {
        addFinding('warning', 'Hygiene', 'mig-missing-author-id', cs.id, `Changeset "${cs.id}" is missing author metadata.`, cs.line);
      }
      if (cs.runAlways) {
        addFinding('warning', 'Hygiene', 'mig-run-always', cs.id, `Changeset "${cs.id}" sets runAlways=true.`, cs.line);
      }
      if (!cs.failOnError) {
        addFinding('warning', 'Hygiene', 'mig-run-always', cs.id, `Changeset "${cs.id}" sets failOnError=false.`, cs.line);
      }
      if (cs.destructive && !cs.hasRollback) {
        addFinding('error', 'Security', 'mig-destructive-sql', cs.id, `Changeset "${cs.id}" runs destructive DDL without a rollback block.`, cs.line);
      } else if (cs.mutates && !cs.hasRollback) {
        addFinding('warning', 'Hygiene', 'mig-missing-rollback', cs.id, `Changeset "${cs.id}" mutates schema without a rollback block.`, cs.line);
      }
    }
  }

  // Build unified rows
  const rows = [];
  let idx = 0;
  const findingsFor = (name) => findings.filter((f) => f.target === name);

  for (const s of settings) {
    const f = findingsFor(s.name);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: s.line,
      name: s.name,
      scope: s.scope,
      kind: 'setting',
      value: s.value,
      security: err ? 'high-risk' : (warn ? 'review' : 'ok'),
      badge: SECRET_KEY_RE.test(s.name) ? 'secret' : '',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: s.raw,
      findings: f,
      attrs: [
        { key: 'Setting', value: s.name },
        { key: 'Scope', value: s.scope },
        { key: 'Value', value: s.value },
        { key: 'Line', value: String(s.line) },
      ],
    });
  }

  for (const cs of changesets) {
    const f = findingsFor(cs.id);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: cs.line,
      name: cs.id,
      scope: cs.author,
      kind: 'changeset',
      value: cs.hasRollback ? 'rollback: yes' : 'rollback: none',
      security: cs.destructive ? 'destructive' : (cs.runAlways ? 'runAlways' : 'standard'),
      badge: cs.hasRollback ? 'rollback' : 'no-rollback',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: cs.raw,
      findings: f,
      attrs: [
        { key: 'Changeset ID', value: cs.id },
        { key: 'Author', value: cs.author },
        { key: 'Context', value: cs.context },
        { key: 'Rollback', value: cs.hasRollback ? 'defined' : 'missing' },
        { key: 'runAlways', value: String(cs.runAlways) },
        { key: 'Line', value: String(cs.line) },
      ],
    });
  }

  for (const inc of includes) {
    const f = findingsFor(inc.target);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: inc.line,
      name: inc.target,
      scope: inc.kind,
      kind: 'include',
      value: inc.context,
      security: warn ? 'path-risk' : 'include',
      badge: '',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: inc.raw,
      findings: f,
      attrs: [
        { key: 'Target', value: inc.target },
        { key: 'Kind', value: inc.kind },
        { key: 'Context', value: inc.context },
        { key: 'Line', value: String(inc.line) },
      ],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta,
    totalLines: lines.length,
    settings,
    changesets,
    includes,
    findings,
    hygieneItems,
    rows,
    stats: {
      rowCount: rows.length,
      settingCount: settings.length,
      changesetCount: changesets.length,
      includeCount: includes.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Database Migration Security & Rollback Audit', ''];
  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName}`);
    out.push('');
    out.push(`- Format: ${parsed.meta.format} (${parsed.meta.dialect})`);
    out.push(`- Settings: ${parsed.stats.settingCount}, Changesets: ${parsed.stats.changesetCount}, Includes: ${parsed.stats.includeCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    out.push('');
    if (parsed.findings.length) {
      out.push('| Severity | Rule | Target | Line | Finding |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    } else {
      out.push('No security or hygiene findings detected.');
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# Database Migration Config Diff',
    '',
    `Comparing \`${leftName}\` (${left.meta.format}) vs \`${rightName}\` (${right.meta.format}).`,
    '',
    '| Metric | Left | Right |',
    '| --- | --- | --- |',
    `| Dialect | ${left.meta.dialect} | ${right.meta.dialect} |`,
    `| Settings | ${left.stats.settingCount} | ${right.stats.settingCount} |`,
    `| Changesets | ${left.stats.changesetCount} | ${right.stats.changesetCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`,
    '',
  ];
  const leftKeys = new Set(left.settings.map((s) => s.name));
  const rightKeys = new Set(right.settings.map((s) => s.name));
  const added = [...rightKeys].filter((x) => !leftKeys.has(x));
  const removed = [...leftKeys].filter((x) => !rightKeys.has(x));
  out.push('## Setting Changes', '');
  out.push(`- Added: ${added.length ? added.join(', ') : 'none'}`);
  out.push(`- Removed: ${removed.length ? removed.join(', ') : 'none'}`);
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Database Migration Inventory: ${fileName}`,
    '',
    `Format: ${parsed.meta.format} | Dialect: ${parsed.meta.dialect} | Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Item | Scope | Kind | Value | Posture | Status | Line |',
    '| --- | --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseFlywayLiquibaseConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
