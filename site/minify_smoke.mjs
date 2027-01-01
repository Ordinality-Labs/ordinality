import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import vm from 'node:vm';
import { minifyCss, minifyHtml, minifyJs } from './minify.mjs';

export function runMinifySmoke({ coreCss, coreJs } = {}) {
  // 1. minifyCss: empty and comment/whitespace-only inputs.
  assert.equal(minifyCss(''), '', 'minifyCss: empty input should return empty string');
  assert.equal(minifyCss('   \n\t\r\f  '), '', 'minifyCss: whitespace-only input should return empty string');
  assert.equal(minifyCss('/* only comment */'), '', 'minifyCss: comment-only input should return empty string');
  assert.equal(
    minifyCss('  /* a */  /* b */ \n '),
    '',
    'minifyCss: comments and whitespace only should return empty string'
  );

  // 2. minifyCss: preserve string literals (escapes, spaces, structural tokens).
  assert.equal(
    minifyCss('.a { content: "hello  :  { ; , > } \\"world\\""; font-family: \'Open  Sans\';}'),
    '.a{content:"hello  :  { ; , > } \\"world\\"";font-family:\'Open  Sans\'}',
    'minifyCss: must preserve quoted string contents and escapes'
  );

  // 3. minifyCss: preserve calc() operator spacing and media queries.
  assert.equal(
    minifyCss('.box { width: calc(100% - 2rem); height: calc(10px + 20px); }'),
    '.box{width:calc(100% - 2rem);height:calc(10px + 20px);}',
    'minifyCss: must preserve calc() operator spacing'
  );
  assert.equal(
    minifyCss('@media (max-width: 768px) { .a > .b, .c { margin: 0 auto; /* trim */ } }'),
    '@media (max-width:768px){.a>.b,.c{margin:0 auto;}}',
    'minifyCss: must preserve media query spacing and strip comments'
  );
  assert.equal(
    minifyCss(
      '@layer site-base, control-states, site-overrides;\n' +
      '@layer site-base { .pill { color: var(--ink); } @media (max-width: 36rem) { .pill { padding: 0; } } }\n' +
      '@layer site-overrides { .btn:hover { background: var(--cobalt-hover); } }'
    ),
    '@layer site-base,control-states,site-overrides;@layer site-base{.pill{color:var(--ink);}@media (max-width:36rem){.pill{padding:0;}}}@layer site-overrides{.btn:hover{background:var(--cobalt-hover);}}',
    'minifyCss: must preserve @layer order declarations and nested layer/media blocks'
  );

  // 4. minifyJs: empty and comment/whitespace-only inputs.
  assert.equal(minifyJs('', 'empty.js'), '', 'minifyJs: empty input should return empty string');
  assert.equal(
    minifyJs('  // line comment\n  /* block\ncomment */  ', 'comments.js'),
    '',
    'minifyJs: comment/whitespace-only input should return empty string'
  );

  // 5. minifyJs: strings and nested template literals.
  const stringAndTplSrc = [
    'const s = "a  \\"b\\"  c";',
    "const t = 'x  \\'y\\'  z';",
    'const tpl = `line1\nline2 ${`nested ${"inner " + \'str\'}`} end`;',
    '({ s, t, tpl });',
  ].join('\n');
  const stringAndTplMin = minifyJs(stringAndTplSrc, 'strings.js');
  const stringAndTplRes = vm.runInNewContext(stringAndTplMin);
  assert.equal(stringAndTplRes.s, 'a  "b"  c', 'minifyJs: double-quoted string mismatch');
  assert.equal(stringAndTplRes.t, "x  'y'  z", 'minifyJs: single-quoted string mismatch');
  assert.equal(
    stringAndTplRes.tpl,
    'line1\nline2 nested inner str end',
    'minifyJs: nested template literal mismatch'
  );

  // 6. minifyJs: regex literals vs division operators.
  const regexSrc = [
    'function checkRegex(a, b) {',
    '  const r = /foo\\/bar[a/b]/gi;',
    '  const q = a / b / 2;',
    '  return /baz/.test("baz") ? r.source + ":" + q : "";',
    '}',
    'checkRegex(8, 2);',
  ].join('\n');
  const regexMin = minifyJs(regexSrc, 'regex.js');
  assert.equal(
    vm.runInNewContext(regexMin),
    'foo\\/bar[a/b]:2',
    'minifyJs: must preserve regex literals and division operators'
  );

  // 7. minifyJs: ASI boundaries, safe punctuator newline stripping, and operator/keyword spacing.
  const asiSrc = [
    'function getNothing() {',
    '  return',
    '  42',
    '}',
    'const a = 1',
    'const b = 2',
    'const arr = [',
    '  a + +b,',
    '  b - -a,',
    '  1e-5 + 2E+3,',
    '];',
    '({ nothing: getNothing(), sum: a + b, arr, matched: (function(){ return /ok/.test("ok"); })() });',
  ].join('\n');
  const asiMin = minifyJs(asiSrc, 'asi.js');
  const asiRes = vm.runInNewContext(asiMin);
  assert.equal(asiRes.nothing, undefined, 'minifyJs: must preserve ASI newline after return');
  assert.equal(asiRes.sum, 3, 'minifyJs: must preserve ASI newline between declarations');
  assert.deepEqual(
    Array.from(asiRes.arr),
    [3, 3, 2000.00001],
    'minifyJs: must preserve + + / - - spacing and scientific notation'
  );
  assert.equal(asiRes.matched, true, 'minifyJs: must preserve space between return and regex literal');
  assert.equal(
    minifyJs('const arr = [\n  1,\n  2,\n];\n', 'punct.js'),
    'const arr=[1,2,];',
    'minifyJs: should collapse newlines after safe punctuators'
  );

  // 8. minifyJs: invalid syntax must be rejected, and ESM exports must be accepted when isModule is true.
  assert.throws(
    () => minifyJs('function broken( {', 'broken.js'),
    SyntaxError,
    'minifyJs: invalid JS syntax must throw SyntaxError'
  );
  const esmMin = minifyJs(
    'export const a = 1;\nexport function f(x) { return x + a; }\n',
    'mod.mjs',
    { isModule: true }
  );
  assert.ok(esmMin.includes('export const a=1;'), 'minifyJs: must preserve export const in module mode');
  assert.ok(esmMin.includes('export function f(x)'), 'minifyJs: must preserve export function in module mode');

  // 8b. minifyHtml: preserves <pre>, <code>, <script>, quoted attrs, and inline spacing while stripping comments and inter-block whitespace.
  const htmlSrc = [
    '<!doctype html>',
    '<!-- comment -->',
    '<html lang="en">',
    '  <body>',
    '    <p title="a  >  b">Hello <a href="/">world</a> <span>!</span></p>',
    '    <pre><code>  keep\n    indent\n</code></pre>',
    '    <script type="application/ld+json">{"a": "b  c"}</script>',
    '  </body>',
    '</html>',
  ].join('\n');
  const htmlMin = minifyHtml(htmlSrc);
  assert.ok(!htmlMin.includes('<!-- comment -->'), 'minifyHtml: must strip HTML comments');
  assert.ok(htmlMin.includes('title="a  >  b"'), 'minifyHtml: must preserve quoted attribute values');
  assert.ok(
    htmlMin.includes('<p title="a  >  b">Hello <a href="/">world</a> <span>!</span></p>'),
    `minifyHtml: must preserve inline spacing, got: ${htmlMin}`
  );
  assert.ok(
    htmlMin.includes('<pre><code>  keep\n    indent\n</code></pre>'),
    'minifyHtml: must preserve <pre><code> whitespace verbatim'
  );
  assert.ok(
    htmlMin.includes('<script type="application/ld+json">{"a": "b  c"}</script>'),
    'minifyHtml: must preserve <script> contents verbatim'
  );

  // 9. Performance regression check on bundled workbench-core.css and workbench-core.js.
  if (typeof coreCss === 'string' && typeof coreJs === 'string') {
    assert.ok(
      coreCss.length > 50_000,
      `Expected substantial workbench-core.css input, got ${coreCss.length} chars`
    );
    assert.ok(
      coreJs.length > 100_000,
      `Expected substantial workbench-core.js input, got ${coreJs.length} chars`
    );

    const t0 = performance.now();
    const minCss = minifyCss(coreCss);
    const t1 = performance.now();
    const minJs = minifyJs(coreJs, 'workbench-core.js');
    const t2 = performance.now();

    const cssMs = t1 - t0;
    const jsMs = t2 - t1;
    const totalMs = t2 - t0;

    assert.ok(minCss.length > 0, 'minifyCss: workbench-core.css output must be non-empty');
    assert.ok(minJs.length > 0, 'minifyJs: workbench-core.js output must be non-empty');
    assert.ok(
      cssMs < 250,
      `minifyCss(workbench-core.css) took ${cssMs.toFixed(1)} ms (expected < 250 ms)`
    );
    assert.ok(
      jsMs < 250,
      `minifyJs(workbench-core.js) took ${jsMs.toFixed(1)} ms (expected < 250 ms)`
    );
    assert.ok(
      totalMs < 250,
      `Combined minification of workbench-core.{css,js} took ${totalMs.toFixed(1)} ms (expected < 250 ms)`
    );
  }
}
