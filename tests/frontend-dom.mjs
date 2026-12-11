import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { runInNewContext } from 'node:vm';
import { Window } from 'happy-dom';

const markup = await readFile(new URL('../static/index.html', import.meta.url), 'utf8');
const source = await readFile(new URL('../static/app.js', import.meta.url), 'utf8');
const profile = { id: 'alice', name: 'Alice', histerConnected: true };
const reply = (data, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => data });

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

async function until(condition, message = 'Expected DOM state') {
  const deadline = Date.now() + 2000;
  while (!condition() && Date.now() < deadline) await delay(1);
  assert.ok(condition(), typeof message === 'function' ? message() : message);
}

// ponytail: DOM/fetch lifecycle only; add browser checks when layout coverage is needed.
async function page(authenticated = true) {
  const window = new Window({
    url: 'http://localhost:8787/',
    settings: { disableJavaScriptEvaluation: true, disableJavaScriptFileLoading: true, disableCSSFileLoading: true },
  });
  window.document.write(markup);
  const byId = id => window.document.getElementById(id);
  const requests = [];
  const unexpected = [];
  const timers = new Map();
  let timerId = 0;
  const app = {
    window, byId, requests,
    respond: () => undefined,
    input(id, value) {
      byId(id).value = value;
      byId(id).dispatchEvent(new window.Event('input', { bubbles: true }));
    },
    submit(id) {
      const form = byId(id);
      form.dispatchEvent(new window.SubmitEvent('submit', { bubbles: true, cancelable: true, submitter: form.querySelector('[type="submit"]') }));
    },
    key(element, key) { element.dispatchEvent(new window.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true })); },
    runTimers() {
      const callbacks = [...timers.values()];
      timers.clear();
      callbacks.forEach(callback => callback());
    },
    async close() {
      await window.happyDOM.close();
      assert.deepEqual(unexpected, [], 'Every HTTP request must have a fixture');
    },
  };
  const fetch = async (path, options) => {
    const url = new URL(path, window.location.href);
    requests.push({ url, options });
    const override = await app.respond(url, options);
    if (override !== undefined) return override;
    switch (url.pathname) {
      case '/api/config': return reply({ canRegister: false, hister: true, searchUrl: 'https://search.example/?q={query}' });
      case '/api/me': return authenticated ? reply(profile) : reply({ error: 'Sign in required' }, 401);
      case '/api/login': return reply(profile);
      case '/api/logout': return reply({});
      case '/api/bookmarks': return reply({ bookmarks: [], nextCursor: null });
      case '/api/tags': return reply({ tags: [], nextCursor: null });
      case '/api/lists': return reply({ lists: [{ id: 'reading', name: 'Reading' }] });
      case '/api/history':
      case '/api/hister/search': return reply({ documents: [], nextCursor: null });
      default:
        unexpected.push(path);
        throw new Error(`Unexpected request: ${path}`);
    }
  };
  runInNewContext(source.replace(/^export /gm, ''), {
    window, document: window.document, localStorage: window.localStorage,
    location: window.location, history: window.history,
    Option: function(text, value) {
      const option = window.document.createElement('option');
      option.textContent = text;
      option.value = value;
      return option;
    },
    URL, URLSearchParams, structuredClone, fetch, console,
    setTimeout: callback => { timers.set(++timerId, callback); return timerId; },
    clearTimeout: id => timers.delete(id),
  }, { filename: 'static/app.js' });
  await until(() => byId('boot-status').hidden, 'Boot completes');
  return app;
}

const app = await page(false);
try {
  assert.equal(app.byId('login-view').hidden, false);
  assert.equal(app.byId('home-view').hidden, true);
  app.input('username', 'alice');
  app.input('password', 'test-password-123');
  app.submit('login-form');
  await until(() => !app.byId('home-view').hidden, () => app.byId('login-form').querySelector('.form-error').textContent || app.byId('notice').textContent || 'Login completes');
  await until(() => app.byId('bookmark-grid').getAttribute('aria-busy') === 'false');
  assert.equal(app.byId('account-name').textContent, 'Alice');
  assert.equal(app.byId('password').value, '');
  assert.ok(app.requests.some(request => request.url.pathname === '/api/history'));
  app.byId('customize').click();
  assert.equal(app.byId('settings-dialog').open, true);
  app.input('setting-greeting', 'My reading room');
  app.submit('settings-form');
  await until(() => !app.byId('settings-dialog').open);
  assert.equal(app.byId('greeting').textContent, 'My reading room');
  assert.equal(JSON.parse(app.window.localStorage.getItem('karasearch:alice:preferences')).greeting, 'My reading room');
  app.byId('logout').click();
  await until(() => !app.byId('login-view').hidden);
  assert.equal(app.byId('home-view').hidden, true);
  assert.equal(app.byId('bookmark-grid').children.length, 0);
} finally { await app.close(); }

for (const endSession of ['logout', 'expiry']) {
  const app = await page();
  try {
    app.byId('customize').click();
    app.input('setting-api-key', 'alice-unsaved-key');
    app.input('setting-hister', 'alice-unsaved-token');
    app.byId('key-error').textContent = 'Old account error';
    app.byId('settings-dialog').close();
    if (endSession === 'logout') app.byId('logout').click();
    else {
      app.respond = url => url.pathname === '/api/bookmarks' ? reply({ error: 'Session expired' }, 401) : undefined;
      app.byId('refresh').click();
    }
    await until(() => !app.byId('login-view').hidden);
    assert.equal(app.byId('setting-api-key').value, '', `${endSession} clears pending Karakeep key`);
    assert.equal(app.byId('setting-hister').value, '', `${endSession} clears pending Hister token`);
    assert.equal(app.byId('key-error').textContent, '');
    app.respond = url => url.pathname === '/api/login' ? reply({ ...profile, id: 'bob', name: 'Bob' }) : undefined;
    app.input('username', 'bob');
    app.input('password', 'test-password-456');
    app.submit('login-form');
    await until(() => !app.byId('home-view').hidden);
    app.byId('customize').click();
    assert.equal(app.byId('account-name').textContent, 'Bob');
    assert.equal(app.byId('setting-api-key').value, '');
    assert.equal(app.byId('setting-hister').value, '');
  } finally { await app.close(); }
}

for (const nextUser of ['alice', 'bob']) {
  for (const delayed of ['response', 'body']) {
    const app = await page();
    const pending = deferred();
    try {
      app.respond = url => url.searchParams.get('q') === 'old-session'
        ? delayed === 'response' ? pending.promise : { ok: false, status: 401, json: () => pending.promise }
        : undefined;
      app.input('search-input', 'old-session');
      app.runTimers();
      await until(() => app.requests.some(request => request.url.searchParams.get('q') === 'old-session'));
      app.byId('logout').click();
      await until(() => !app.byId('login-view').hidden);
      app.respond = url => url.pathname === '/api/login' ? reply({ ...profile, id: nextUser, name: nextUser }) : undefined;
      app.input('username', nextUser);
      app.input('password', 'test-password-456');
      app.submit('login-form');
      await until(() => !app.byId('home-view').hidden);
      pending.resolve(delayed === 'response' ? reply({ error: 'Old session expired' }, 401) : { error: 'Old session expired' });
      await delay(0);
      assert.equal(app.byId('home-view').hidden, false, `Late ${delayed} 401 must not end ${nextUser}'s new session`);
      assert.equal(app.byId('account-name').textContent, nextUser);
      app.respond = url => url.pathname === '/api/bookmarks' ? reply({ error: 'Current session expired' }, 401) : undefined;
      app.byId('refresh').click();
      await until(() => !app.byId('login-view').hidden, 'Current-session 401 still signs out');
    } finally { pending.resolve(reply({ error: 'Finished' }, 401)); await app.close(); }
  }
}

const folders = await page();
const firstFolder = deferred();
try {
  let attempts = 0;
  folders.respond = url => {
    if (url.searchParams.get('list') !== 'reading') return;
    attempts++;
    return attempts === 1 ? firstFolder.promise : reply({ bookmarks: [{ id: 'book', title: 'Reading link', content: { url: 'https://example.com/read' } }] });
  };
  const details = folders.byId('folder-bar').querySelector('details');
  details.open = true;
  await until(() => attempts === 1);
  details.open = false;
  details.open = true;
  await delay(0);
  assert.equal(attempts, 1, 'Pending folder request is not duplicated');
  firstFolder.resolve(reply({ error: 'Folder upstream unavailable' }, 503));
  await until(() => folders.byId('notice').textContent.includes('Folder upstream unavailable'));
  assert.match(details.textContent, /retry/i, 'Failed folder shows retry guidance');
  details.open = false;
  await delay(0);
  details.open = true;
  await until(() => details.querySelector('a'));
  assert.equal(attempts, 2);
  assert.equal(details.querySelector('a').href, 'https://example.com/read');
  details.open = false;
  await delay(0);
  details.open = true;
  await delay(0);
  assert.equal(attempts, 2, 'Successful folder contents stay cached');
} finally { firstFolder.resolve(reply({ error: 'Finished' }, 503)); await folders.close(); }

const searchResult = { bookmarks: [{ id: 'found', title: 'Found page', content: { type: 'link', url: 'https://example.com/found' }, tags: [] }], nextCursor: null };
for (const dismissal of ['escape-before-debounce', 'escape', 'pointer', 'focus']) {
  const app = await page();
  const pending = deferred();
  try {
    app.respond = url => url.pathname === '/api/bookmarks' && url.searchParams.get('q') === 'find' ? pending.promise : undefined;
    const input = app.byId('search-input');
    app.input('search-input', 'find');
    if (dismissal === 'escape-before-debounce') app.key(input, 'Escape');
    app.runTimers();
    await until(() => app.requests.some(request => request.url.searchParams.get('q') === 'find'));
    if (dismissal === 'escape') app.key(input, 'Escape');
    if (dismissal === 'pointer') app.byId('greeting').dispatchEvent(new app.window.Event('pointerdown', { bubbles: true }));
    if (dismissal === 'focus') app.byId('refresh').focus();
    pending.resolve(reply(searchResult));
    await until(() => app.byId('result-status').textContent === '1 Karakeep bookmark');
    await delay(0);
    assert.equal(app.byId('suggestions').hidden, true, `${dismissal} stays dismissed after late results`);
    input.focus();
    app.key(input, 'ArrowDown');
    assert.equal(app.byId('suggestions').hidden, false, 'ArrowDown explicitly reopens suggestions');
    assert.match(app.byId('suggestions').textContent, /Found page/);
    app.key(app.window.document.activeElement, 'Escape');
    app.input('search-input', 'new query');
    app.runTimers();
    await until(() => !app.byId('suggestions').hidden, 'New query enables suggestions again');
  } finally { pending.resolve(reply(searchResult)); await app.close(); }
}

const keyboard = await page();
const lateResults = deferred();
try {
  keyboard.respond = url => url.pathname === '/api/bookmarks' && url.searchParams.has('q') ? lateResults.promise : undefined;
  keyboard.input('search-input', 'find');
  keyboard.runTimers();
  keyboard.key(keyboard.byId('search-input'), 'ArrowDown');
  const focused = keyboard.window.document.activeElement;
  assert.equal(focused.tagName, 'BUTTON');
  assert.ok(keyboard.byId('suggestions').contains(focused));
  lateResults.resolve(reply(searchResult));
  await until(() => keyboard.byId('result-status').textContent === '1 Karakeep bookmark');
  await delay(0);
  assert.equal(keyboard.window.document.activeElement, focused, 'Async results preserve focused suggestion');
  assert.equal(focused.isConnected, true);
  keyboard.key(focused, 'ArrowUp');
  assert.equal(keyboard.window.document.activeElement, keyboard.byId('search-input'));
  assert.match(keyboard.byId('suggestions').textContent, /Found page/, 'Deferred results appear after leaving suggestion navigation');
  keyboard.key(keyboard.byId('search-input'), 'ArrowDown');
  assert.match(keyboard.window.document.activeElement.textContent, /Found page/);
} finally { lateResults.resolve(reply(searchResult)); await keyboard.close(); }

console.log('Frontend DOM lifecycle, isolation, folder retry and suggestion checks passed.');
