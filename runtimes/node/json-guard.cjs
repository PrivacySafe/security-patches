'use strict';
// SPDX-License-Identifier: CC0-1.0
// =============================================================================
// json-guard - in-process stopgap for CVE-2026-143945 (memory corruption in
// JSON.parse() on deeply nested, malformed input; Node.js 26 before 26.15.1
// and 27 alpha builds before 27.0.0-alpha.0.4.0)
//
// If this software is helpful, consider a donation to our 501c3 nonprofit:
// https://privacysafe.foundation
//
// Load it before any application code:
//
//   node --require /usr/local/lib/privacysafe/json-guard.cjs app.js
//   NODE_OPTIONS="--require=/usr/local/lib/privacysafe/json-guard.cjs" ...
//
// node-dec2026-check.sh `guard --unit <name>` does this for a systemd unit.
//
// What it does: the Node.js advisory says the bug fires when V8's parser
// rejects "certain deeply nested, malformed documents", and that catching the
// SyntaxError does not help, because the memory is already corrupted. This
// replaces JSON.parse with a function that first walks the text once and
// refuses, with its own SyntaxError and before V8 ever sees it, any document
// nested deeper than JSON_GUARD_MAX_DEPTH (default 256) arrays and objects.
// Everything else goes to the real JSON.parse unchanged, reviver included.
// Express's express.json(), body-parser, Fastify, Koa, and most libraries call
// the global JSON.parse at request time, so they are covered.
//
// This is a reduction, not a fix. The exact trigger was not published, so a
// shallower malformed document might still reach the bug; Node's own internals
// that captured JSON.parse before this file loaded (some built-in modules do)
// are not covered, nor is a native addon. Upgrade Node; then drop this.
//
// Environment:
//   JSON_GUARD=block          refuse deep documents (default)
//   JSON_GUARD=log            parse normally but report each deep document and its caller
//   JSON_GUARD=off            do nothing
//   JSON_GUARD_MAX_DEPTH=256  the nesting limit
//   JSON_GUARD_FORCE=1        stay active on a runtime that is not affected
//   JSON_GUARD_QUIET=1        no one-line "active" notice at startup
//
// Run it directly to test it on this runtime:
//   node json-guard.cjs --self-test
// =============================================================================

const GUARD_VERSION = '1.0.0';
const MARK = Symbol.for('privacysafe.jsonGuard');
const TAG = '[json-guard]';

function verCmp(a, b) {
    const x = a.split(/[.-]/), y = b.split(/[.-]/);
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
        const p = x[i] ?? '', q = y[i] ?? '';
        const np = Number(p), nq = Number(q);
        if (!Number.isNaN(np) && !Number.isNaN(nq) && p !== '' && q !== '') { if (np !== nq) return np - nq; }
        else if (p !== q) return p < q ? -1 : 1;
    }
    return 0;
}

// affected: 26.0.0 to 26.15.0, and 27 alpha builds before 27.0.0-alpha.0.4.0
function runtimeAffected(v = process.versions.node) {
    const major = Number(v.split('.')[0]);
    if (major === 26) return verCmp(v, '26.15.1') < 0;
    if (major === 27 && /alpha/.test(v)) return verCmp(v, '27.0.0-alpha.0.4.0') < 0;
    return false;
}

// depth of the deepest array or object, ignoring brackets inside strings; stops early past limit
function nestingDepth(text, limit) {
    let depth = 0, max = 0, inStr = false;
    for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (inStr) {
            if (c === 92) i++;            // backslash: skip the escaped character
            else if (c === 34) inStr = false;
            continue;
        }
        if (c === 34) inStr = true;
        else if (c === 91 || c === 123) { if (++depth > max) { max = depth; if (max > limit) return max; } }
        else if (c === 93 || c === 125) { if (depth > 0) depth--; }
    }
    return max;
}

function install(opts = {}) {
    if (globalThis[MARK]) return globalThis[MARK];
    const env = process.env;
    const mode = (opts.mode || env.JSON_GUARD || 'block').toLowerCase();
    const say = (msg) => { try { process.stderr.write(`${TAG} ${msg}\n`); } catch { /* no stderr */ } };
    if (mode === 'off') return (globalThis[MARK] = { active: false, reason: 'JSON_GUARD=off' });
    if (!runtimeAffected() && !opts.force && env.JSON_GUARD_FORCE !== '1') {
        if (env.JSON_GUARD_QUIET !== '1') say(`Node ${process.version} is not affected by CVE-2026-143945; the guard stays off`);
        return (globalThis[MARK] = { active: false, reason: 'runtime not affected' });
    }
    const limit = Math.max(8, Number(opts.maxDepth || env.JSON_GUARD_MAX_DEPTH) || 256);
    const blocking = mode !== 'log';
    const realParse = JSON.parse;
    const seen = new Set();
    function caller() {
        const s = (new Error().stack || '').split('\n').slice(2).find((l) => !l.includes('json-guard') && !l.includes('node:internal')) || '';
        return s.trim().replace(/^at /, '');
    }
    const guardedParse = function parse(text, reviver) {
        if (typeof text === 'string' && text.length > limit) {
            const d = nestingDepth(text, limit);
            if (d > limit) {
                const where = caller();
                if (!seen.has(where)) { seen.add(where); say(`${blocking ? 'blocked' : 'saw'} JSON nested deeper than ${limit} (${text.length} bytes) from ${where || 'unknown caller'}`); }
                if (blocking) {
                    const e = new SyntaxError(`JSON nested deeper than ${limit} levels refused (json-guard, CVE-2026-143945)`);
                    e.code = 'ERR_JSON_GUARD_DEPTH';
                    throw e;
                }
            }
        }
        return realParse.call(JSON, text, reviver);
    };
    Object.defineProperty(guardedParse, 'length', { value: 2 });
    JSON.parse = guardedParse;
    const state = { active: true, mode: blocking ? 'block' : 'log', limit, version: GUARD_VERSION, restore() { JSON.parse = realParse; this.active = false; } };
    globalThis[MARK] = state;
    if (env.JSON_GUARD_QUIET !== '1') say(`active v${GUARD_VERSION} mode=${state.mode} max-depth=${limit} node=${process.version} pid=${process.pid}`);
    return state;
}

// ---------- self-test --------------------------------------------------------
function selfTest() {
    const st = install({ force: true, mode: 'block' });
    console.log(`json-guard ${GUARD_VERSION} self-test on Node ${process.version} (${runtimeAffected() ? 'affected' : 'not affected'} by CVE-2026-143945)`);
    if (!st.active) { console.log(`not active: ${st.reason}`); process.exit(1); }
    const results = [];
    const check = (ok, msg) => results.push([ok, msg]);
    check(JSON.stringify(JSON.parse('{"a":[1,2,{"b":"c"}]}')) === '{"a":[1,2,{"b":"c"}]}', 'ordinary JSON parses unchanged');
    check(JSON.parse('{"a":1}', (k, v) => (k === 'a' ? v + 1 : v)).a === 2, 'a reviver still runs');
    const ok200 = '['.repeat(200) + ']'.repeat(200);
    let pass = true; try { JSON.parse(ok200); } catch { pass = false; }
    check(pass, `nesting of 200 parses (limit ${st.limit})`);
    const deep = '['.repeat(st.limit + 50);   // deep and malformed: never reaches V8
    let code = '';
    try { JSON.parse(deep); } catch (e) { code = e.code || e.name; }
    check(code === 'ERR_JSON_GUARD_DEPTH', 'deep, malformed JSON is refused by the guard, not by V8');
    const deepOk = '['.repeat(st.limit + 50) + ']'.repeat(st.limit + 50);
    code = ''; try { JSON.parse(deepOk); } catch (e) { code = e.code || e.name; }
    check(code === 'ERR_JSON_GUARD_DEPTH', 'deep, well-formed JSON is refused too');
    const inString = JSON.stringify({ s: '['.repeat(st.limit * 3) });
    pass = true; try { JSON.parse(inString); } catch { pass = false; }
    check(pass, 'brackets inside strings do not count');
    code = ''; try { JSON.parse('{"a":'); } catch (e) { code = e.name; }
    check(code === 'SyntaxError', 'ordinary malformed JSON still throws SyntaxError');
    let bad = 0;
    for (const [ok, msg] of results) { console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${msg}`); if (!ok) bad++; }
    console.log(bad ? `${bad} check(s) failed - do not rely on the guard on this runtime` : 'all checks passed');
    process.exit(bad ? 1 : 0);
}

if (require.main === module) {
    if (process.argv.includes('--self-test')) selfTest();
    else if (process.argv.includes('--version')) console.log(GUARD_VERSION);
    else console.log('Load with --require, or run with --self-test. See the header of this file.');
} else {
    install();
}

module.exports = { install, nestingDepth, runtimeAffected, GUARD_VERSION };
