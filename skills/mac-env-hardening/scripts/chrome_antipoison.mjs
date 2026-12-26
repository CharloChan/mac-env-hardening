#!/usr/bin/env node
/**
 * chrome_antipoison.mjs — Zero-dependency Node.js (v22+) CDP automation helper
 * for mac-env-hardening Stage 5 (anti-GeoIP-poisoning / 防送中).
 *
 * Connects to the user's running local Google Chrome via:
 *   ws://127.0.0.1:9222/devtools/browser
 * (enabled by user on chrome://inspect/#remote-debugging).
 *
 * Safety invariants:
 * - Never types passwords, cookies, or tokens.
 * - Never solves or bypasses CAPTCHAs, reCAPTCHA, 2FA, or passkey prompts.
 * - Never closes the user's pre-existing tabs; closes only tabs it creates
 *   (unless --keep-login-tabs is passed and a page needs manual sign-in).
 * - Redacts email addresses in JSON output.
 *
 * Usage:
 *   node chrome_antipoison.mjs --open-debug
 *   node chrome_antipoison.mjs --check-only [--ws ws://127.0.0.1:9222/devtools/browser] [--authuser 0]
 *   node chrome_antipoison.mjs --apply [--keep-login-tabs] [--skip-meta] [--authuser 0]
 */

import { execFileSync } from 'node:child_process';
import net from 'node:net';

const args = process.argv.slice(2);
const hasFlag = (f) => args.includes(f);
const getArg = (f, fallback) => {
  const i = args.indexOf(f);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

const MODE_OPEN_DEBUG = hasFlag('--open-debug');
const MODE_DISABLE_DEBUG = hasFlag('--disable-debug');
const MODE_CLEAR_CLAUDE_ONLY = hasFlag('--clear-claude-only');
const CLEAR_CLAUDE_SITE_DATA = hasFlag('--clear-claude-site-data') || MODE_CLEAR_CLAUDE_ONLY;
const MODE_APPLY = hasFlag('--apply') || MODE_CLEAR_CLAUDE_ONLY;
const MODE_CHECK = hasFlag('--check-only') || (!MODE_APPLY && !MODE_DISABLE_DEBUG);
const KEEP_LOGIN_TABS = hasFlag('--keep-login-tabs');
const KEEP_DEBUG_OPEN = hasFlag('--keep-debug-open');
const SKIP_META = hasFlag('--skip-meta');
const ONLY_META = hasFlag('--only-meta');
const AUTHUSER = getArg('--authuser', '0');
const WS_URL = getArg('--ws', 'ws://127.0.0.1:9222/devtools/browser');

if (hasFlag('--help') || hasFlag('-h')) {
  console.log(`Usage:
  node chrome_antipoison.mjs --open-debug
  node chrome_antipoison.mjs --disable-debug [--ws URL]
  node chrome_antipoison.mjs --check-only [--ws URL] [--authuser N] [--only-meta | --skip-meta]
  node chrome_antipoison.mjs --apply [--clear-claude-site-data] [--keep-login-tabs] [--keep-debug-open] [--only-meta | --skip-meta] [--ws URL] [--authuser N]
  node chrome_antipoison.mjs --clear-claude-only [--keep-debug-open] [--ws URL]`);
  process.exit(0);
}

function getMainChromePid() {
  try {
    const psOut = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8' });
    for (const line of psOut.split('\n')) {
      const m = line.trim().match(/^(\d+)\s+(.+)$/);
      if (!m) continue;
      const [, pid, cmd] = m;
      if (cmd.includes('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome') &&
          !cmd.includes('--type=') &&
          !cmd.includes('--user-data-dir=')) {
        return Number(pid);
      }
    }
  } catch {}
  return null;
}

function isTcpPortOpen(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch {}
      resolve(val);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once('connect', () => finish(true));
    sock.once('error', () => finish(false));
  });
}

function closeInspectTabsInMainChrome() {
  const pid = getMainChromePid();
  if (!pid) return false;
  try {
    const jxa = `
      var chrome = Application(${pid});
      var closed = 0;
      for (var w = 0; w < chrome.windows.length; w++) {
        var win = chrome.windows[w];
        for (var i = win.tabs.length - 1; i >= 0; i--) {
          try {
            if ((win.tabs[i].url() || '').indexOf('chrome://inspect') === 0) {
              win.tabs[i].close();
              closed++;
            }
          } catch (e) {}
        }
      }
      String(closed);
    `;
    const out = execFileSync('osascript', ['-l', 'JavaScript', '-e', jxa], { encoding: 'utf8' }).trim();
    return Number(out) > 0;
  } catch {
    return false;
  }
}

function openRemoteDebuggingTab() {
  // Find main Google Chrome browser process (exclude helpers and --user-data-dir test profiles)
  const mainPid = getMainChromePid();

  const targetUrl = 'chrome://inspect/#remote-debugging';
  if (!mainPid) {
    execFileSync('open', ['-a', 'Google Chrome', targetUrl]);
    console.log(JSON.stringify({
      action: 'launched_chrome_debug_tab',
      url: targetUrl,
      nextStep: '請在打開的 Chrome 分頁中勾選「Allow remote debugging for this browser instance（允許對此瀏覽器執行個體進行遠端偵錯）」，完成後即可執行 --apply。',
    }, null, 2));
    return;
  }

  const jxa = `
    var chrome = Application(${mainPid});
    chrome.activate();
    if (chrome.windows.length === 0) { chrome.Window().make(); }
    var win = chrome.windows[0];
    var existing = null;
    for (var i = 0; i < win.tabs.length; i++) {
      try {
        if ((win.tabs[i].url() || '').indexOf('chrome://inspect') === 0) {
          existing = i + 1;
          break;
        }
      } catch (e) {}
    }
    if (existing) {
      win.activeTabIndex = existing;
      win.tabs[existing - 1].url = '${targetUrl}';
    } else {
      var tab = chrome.Tab({ url: '${targetUrl}' });
      win.tabs.push(tab);
      win.activeTabIndex = win.tabs.length;
    }
    'OK';
  `;
  execFileSync('osascript', ['-l', 'JavaScript', '-e', jxa], { encoding: 'utf8' });
  console.log(JSON.stringify({
    action: 'opened_debug_tab_in_main_chrome',
    pid: mainPid,
    url: targetUrl,
    nextStep: '請在已切換到前景的主 Chrome 分頁中，勾選「Allow remote debugging for this browser instance（允許對此瀏覽器執行個體進行遠端偵錯）」，完成後再執行 --apply。',
  }, null, 2));
}

if (MODE_OPEN_DEBUG) {
  openRemoteDebuggingTab();
  process.exit(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function redactEmail(str) {
  if (!str) return str;
  return String(str).replace(/([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, '$1***$2');
}

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
  }

  static connect(url) {
    return new Promise((resolve, reject) => {
      let ws;
      try {
        ws = new WebSocket(url);
      } catch (e) {
        return reject(new Error(`WebSocket init failed: ${e.message}`));
      }
      const hintTimer = setTimeout(() => {
        console.error('[INFO] 等待 Chrome 視窗確認「Allow / 允許遠端偵錯」...');
      }, 2500);
      const timer = setTimeout(() => {
        clearTimeout(hintTimer);
        try { ws.close(); } catch {}
        reject(new Error(`CDP WebSocket connect timeout (${url}) — 請檢查 Chrome 是否有跳出「允許遠端偵錯」對話框，或確認 chrome://inspect/#remote-debugging 已勾選`));
      }, 60000);
      ws.addEventListener('open', () => {
        clearTimeout(hintTimer);
        clearTimeout(timer);
        resolve(new CDP(ws));
      });
      ws.addEventListener('error', (err) => {
        clearTimeout(hintTimer);
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket connection failed (${url}): ${err.message || err.type || 'Make sure chrome://inspect/#remote-debugging is enabled'}`));
      });
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout on ${method}`));
      }, 25000);
      this.pending.set(id, {
        resolve: (res) => { clearTimeout(timer); resolve(res); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function evalTab(cdp, sessionId, expression) {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  }, sessionId);
  if (res.exceptionDetails) {
    throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
  }
  return res.result?.value;
}

const DEEP_DOM_JS = `
function collectDeep(root, pred, out = []) {
  if (!root) return out;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
  let node = root instanceof Element ? root : walker.nextNode();
  while (node) {
    if (pred(node)) out.push(node);
    if (node.shadowRoot) collectDeep(node.shadowRoot, pred, out);
    node = walker.nextNode();
  }
  return out;
}
function deepText(root) {
  if (!root) return '';
  const parts = [];
  for (const child of root.childNodes) {
    if (child.nodeType === Node.TEXT_NODE) {
      const t = child.textContent.trim();
      if (t) parts.push(t);
    } else if (child.nodeType === Node.ELEMENT_NODE) {
      if (['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(child.tagName)) continue;
      if (child.shadowRoot) parts.push(deepText(child.shadowRoot));
      parts.push(deepText(child));
    }
  }
  return parts.filter(Boolean).join('\\n');
}
function isVisible(el) {
  if (!el) return false;
  const r = el.getBoundingClientRect();
  const s = getComputedStyle(el);
  return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
}
`;

async function openReady(cdp, url, settleMs = 2500, maxWaitMs = 20000) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  await cdp.send('Page.navigate', { url }, sessionId);
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    await sleep(600);
    try {
      const st = await evalTab(cdp, sessionId, `(() => {
        ${DEEP_DOM_JS}
        const txt = deepText(document.body || document.documentElement).trim();
        return { href: location.href, ready: document.readyState, len: txt.length };
      })()`);
      if (st.href !== 'about:blank' && st.ready === 'complete' && st.len > 30) {
        await sleep(settleMs);
        return { targetId, sessionId };
      }
    } catch {}
  }
  return { targetId, sessionId };
}

async function closeTab(cdp, targetId) {
  try { await cdp.send('Target.closeTarget', { targetId }); } catch {}
}

function classifyGate(url, bodyText) {
  const u = (url || '').toLowerCase();
  const t = (bodyText || '').toLowerCase();
  if (/recaptcha|captcha|challenge|checkpoint|auth_platform\/recaptcha/.test(u)) {
    return 'CAPTCHA_OR_CHALLENGE';
  }
  if (/accounts\.google\.com\/(v3\/signin|signin|servicelogin|challenge)/.test(u)) {
    return 'LOGIN_OR_REAUTH_REQUIRED';
  }
  if (/facebook\.com\/login|instagram\.com\/accounts\/login/.test(u)) {
    return 'LOGIN_REQUIRED';
  }
  if (/verify it.?s you|confirm it.?s you|enter your password|passkey|two-factor|驗證您的身分|验证您的身份|輸入密碼|输入密码/.test(t) &&
      /accounts\.google\.com|facebook\.com|instagram\.com/.test(u)) {
    return 'REAUTH_REQUIRED';
  }
  return null;
}

// 1. Reload & verify chrome://policy
async function stepChromePolicy(cdp) {
  const { targetId, sessionId } = await openReady(cdp, 'chrome://policy', 1500, 15000);
  try {
    let reloaded = false;
    if (MODE_APPLY) {
      const r = await evalTab(cdp, sessionId, `(() => {
        ${DEEP_DOM_JS}
        const btn = document.querySelector('#reload-policies') ||
          collectDeep(document, el => el.id === 'reload-policies' || (el.tagName === 'BUTTON' && /reload|重新載入|重新加载/i.test(el.textContent || '')))[0];
        if (!btn) return false;
        btn.click();
        return true;
      })()`);
      reloaded = !!r;
      if (reloaded) await sleep(2000);
    }
    const rows = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const wanted = new Set(['DnsOverHttpsMode', 'WebRtcIPHandling', 'DefaultGeolocationSetting', 'GeolocationBlockedForUrls']);
      const out = {};
      for (const r of collectDeep(document, el => el.tagName === 'POLICY-ROW')) {
        const root = r.shadowRoot || r;
        const name = root.querySelector('#name, .name, .policy-name')?.textContent?.trim();
        if (!wanted.has(name)) continue;
        out[name] = {
          value: root.querySelector('.value, #value')?.textContent?.trim() || '',
          source: root.querySelector('.source, #source')?.textContent?.trim() || '',
          level: root.querySelector('.level, #level')?.textContent?.trim() || '',
        };
      }
      return out;
    })()`);
    const dohOk = rows.DnsOverHttpsMode?.value === 'off';
    const webrtcOk = rows.WebRtcIPHandling?.value === 'disable_non_proxied_udp';
    const geoPolicyLoaded = rows.DefaultGeolocationSetting?.value === '2';
    return {
      status: dohOk && webrtcOk ? 'PASS' : 'WARN',
      reloaded,
      policies: rows,
      note: geoPolicyLoaded
        ? 'All Chrome policies active in chrome://policy.'
        : 'On unmanaged macOS, Chrome loads DnsOverHttpsMode & WebRtcIPHandling as Recommended, while ignoring unmanaged DefaultGeolocationSetting; real blocking is enforced via chrome://settings/content/location.',
    };
  } finally {
    await closeTab(cdp, targetId);
  }
}

// 2. Enforce Chrome Site Settings -> Location = "Don't allow sites to see your location" & remove allowed sites
async function stepChromeLocationSettings(cdp) {
  const { targetId, sessionId } = await openReady(cdp, 'chrome://settings/content/location', 2000, 15000);
  try {
    const readState = async () => evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const radios = collectDeep(document, el => el.tagName === 'SETTINGS-COLLAPSE-RADIO-BUTTON')
        .map(el => ({
          name: el.getAttribute('name') || '',
          label: el.getAttribute('label') || '',
          checked: !!el.checked,
          disabled: !!el.disabled,
        }));
      const blockRadio = radios.find(r => r.name === 'block');
      const askRadio = radios.find(r => r.name === 'ask');
      const lists = collectDeep(document, el => el.tagName === 'SITE-LIST').map(list => {
        const header = (list.getAttribute('category-header') || list.getAttribute('header') || '').trim();
        const entries = collectDeep(list, el => el.tagName === 'SITE-LIST-ENTRY').map(e => deepText(e).replace(/\\n+/g, ' ').trim());
        return { header, entries };
      });
      return { blockChecked: !!blockRadio?.checked, askChecked: !!askRadio?.checked, radios, lists };
    })()`);

    const before = await readState();
    let changed = false;
    let removedAllowExceptions = 0;

    if (MODE_APPLY) {
      if (!before.blockChecked) {
        const clicked = await evalTab(cdp, sessionId, `(() => {
          ${DEEP_DOM_JS}
          const el = collectDeep(document, n => n.tagName === 'SETTINGS-COLLAPSE-RADIO-BUTTON' && n.getAttribute('name') === 'block')[0];
          if (!el) return false;
          const inner = el.shadowRoot?.querySelector('#button, [role="radio"], .disc-wrapper, #labelWrapper') || el;
          inner.click();
          return true;
        })()`);
        if (clicked) {
          await sleep(1200);
          changed = true;
        }
      }
      // Remove any "Allowed to see your location" site exceptions
      for (let attempt = 0; attempt < 25; attempt++) {
        const removed = await evalTab(cdp, sessionId, `(() => {
          ${DEEP_DOM_JS}
          const allowLists = collectDeep(document, el => el.tagName === 'SITE-LIST' && /allowed to see your location|允許查看您的位置|允许查看您的位置/i.test(deepText(el)));
          for (const list of allowLists) {
            const entry = collectDeep(list, el => el.tagName === 'SITE-LIST-ENTRY')[0];
            if (!entry) continue;
            const trash = collectDeep(entry, el => (el.tagName === 'CR-ICON-BUTTON' || el.tagName === 'BUTTON') && /remove|delete|移除|刪除|删除/i.test((el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('title') || '')))[0];
            if (trash) { trash.click(); return true; }
          }
          return false;
        })()`);
        if (!removed) break;
        removedAllowExceptions++;
        await sleep(500);
      }
    }

    const after = await readState();
    return {
      status: after.blockChecked ? 'PASS' : (MODE_CHECK ? 'NEEDS_ACTION' : 'FAIL'),
      beforeBlockChecked: before.blockChecked,
      afterBlockChecked: after.blockChecked,
      changed,
      removedAllowExceptions,
      customLists: after.lists.filter(l => l.entries.length > 0),
    };
  } finally {
    await closeTab(cdp, targetId);
  }
}

// 3. Google Search Region -> United States
async function stepGoogleSearchRegion(cdp) {
  const url = `https://www.google.com/preferences?authuser=${encodeURIComponent(AUTHUSER)}#tabVal=1`;
  const { targetId, sessionId } = await openReady(cdp, url, 2500, 18000);
  try {
    // Ensure "Other settings" tab is active, then click "Language & region"
    const openLangRegion = await evalTab(cdp, sessionId, `(() => {
      const clickByRegex = (sel, re) => {
        const el = Array.from(document.querySelectorAll(sel)).find(e => re.test((e.innerText || e.textContent || '').trim()));
        if (el) { el.click(); return (el.innerText || el.textContent || '').trim(); }
        return null;
      };
      const otherClicked = clickByRegex('g-menu-item, [role="menuitem"], [role="tab"]', /other settings|其他設定|其他设置/i);
      return { otherClicked };
    })()`);
    await sleep(1500);

    const lrClicked = await evalTab(cdp, sessionId, `(() => {
      const el = Array.from(document.querySelectorAll('div[role="link"], a, button, [role="button"]'))
        .find(e => /language & region|語言和地區|语言和地区/i.test((e.innerText || e.textContent || '').trim()));
      if (el) { el.click(); return (el.innerText || el.textContent || '').trim(); }
      return null;
    })()`);
    await sleep(2500);

    const readRegionPage = async () => evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const controls = Array.from(document.querySelectorAll('div[role="link"], a, button, [role="button"], [role="radio"], [role="option"], [role="menuitemradio"]'))
        .filter(isVisible)
        .map(el => ({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute('role') || '',
          ariaChecked: el.getAttribute('aria-checked') || '',
          text: (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120),
        }))
        .filter(c => c.text);
      return {
        url: location.href,
        bodyText: (document.body?.innerText || '').slice(0, 2500),
        controls: controls.slice(0, 40),
      };
    })()`);

    const page1 = await readRegionPage();
    // Look for "Results region" row & check current value
    const regionRowMatch = page1.bodyText.match(/(?:Results region|搜尋結果地區|搜尋結果來源地區|搜索结果区域|搜索结果地区)\s*\n\s*([^\n]+)/i);
    const currentRegion = regionRowMatch ? regionRowMatch[1].trim() : null;
    const isAlreadyUS = currentRegion && /^United States$|^美國$|^美国$/i.test(currentRegion);

    if (MODE_CHECK || isAlreadyUS) {
      return {
        status: isAlreadyUS ? 'PASS' : 'NEEDS_ACTION',
        currentRegion: currentRegion || 'UNKNOWN',
        changed: false,
        url: page1.url,
        ...(currentRegion ? {} : { debugPreview: page1.bodyText.slice(0, 800), debugControls: page1.controls.slice(0, 15) }),
      };
    }

    // Click "Results region"
    const openedRegionList = await evalTab(cdp, sessionId, `(() => {
      const el = Array.from(document.querySelectorAll('div[role="link"], a, button, [role="button"]'))
        .find(e => /results region|搜尋結果地區|搜尋結果來源地區|搜索结果区域|搜索结果地区/i.test((e.innerText || e.textContent || '').trim()));
      if (el) { el.click(); return true; }
      return false;
    })()`);
    await sleep(2500);

    // Click "Show more" if present, then select "United States" / "美國" / "美国"
    await evalTab(cdp, sessionId, `(() => {
      const more = Array.from(document.querySelectorAll('button, [role="button"], div, span'))
        .find(e => /^(show more|顯示更多|显示更多)$/i.test((e.innerText || e.textContent || '').trim()));
      if (more) more.click();
    })()`);
    await sleep(1000);

    const selectedUS = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const candidates = Array.from(document.querySelectorAll('[role="radio"], [role="option"], [role="menuitemradio"], label, div[role="button"], li, g-radio-button-group div'))
        .filter(isVisible);
      const us = candidates.find(el => /^(united states|美國|美国)$/i.test((el.innerText || el.textContent || '').trim()));
      if (us) {
        us.scrollIntoView({ block: 'center' });
        us.click();
        return { clicked: true, text: (us.innerText || us.textContent || '').trim() };
      }
      // Fallback: looser match inside radio/list items
      const fallback = Array.from(document.querySelectorAll('*'))
        .filter(el => el.children.length <= 2 && isVisible(el) && /^(united states|美國|美国)$/i.test((el.innerText || el.textContent || '').trim()))[0];
      if (fallback) {
        fallback.scrollIntoView({ block: 'center' });
        fallback.click();
        return { clicked: true, text: (fallback.innerText || fallback.textContent || '').trim(), fallback: true };
      }
      return { clicked: false, sample: (document.body?.innerText || '').slice(0, 1200) };
    })()`);
    await sleep(1500);

    // Click Confirm / Save button if present
    const confirmed = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const btn = Array.from(document.querySelectorAll('button, [role="button"]'))
        .filter(isVisible)
        .find(el => /^(confirm|save|確認|确认|儲存|保存)$/i.test((el.innerText || el.textContent || '').trim()));
      if (btn) { btn.click(); return (btn.innerText || btn.textContent || '').trim(); }
      return null;
    })()`);
    await sleep(2500);

    // Re-read after confirmation
    const afterPage = await readRegionPage();
    const afterMatch = afterPage.bodyText.match(/(?:Results region|搜尋結果地區|搜尋結果來源地區|搜索结果区域|搜索结果地区)\s*\n\s*([^\n]+)/i);
    const afterRegion = afterMatch ? afterMatch[1].trim() : null;
    const okAfter = afterRegion && /^United States$|^美國$|^美国$/i.test(afterRegion);

    return {
      status: okAfter ? 'PASS' : 'CHECK_REQUIRED',
      beforeRegion: currentRegion,
      afterRegion: afterRegion || 'UNKNOWN',
      openedRegionList,
      selectedUS,
      confirmed,
      url: afterPage.url,
      ...(okAfter ? {} : { debugPreview: afterPage.bodyText.slice(0, 1000) }),
    };
  } finally {
    await closeTab(cdp, targetId);
  }
}

// 4. Google Activity Controls (Timeline / Location History + Web & App Activity + Search Services Personalization)
async function turnOffGoogleControl(cdp, sessionId, labelPatterns, cardName) {
  // First dismiss any "Got it" banner if present
  await evalTab(cdp, sessionId, `(() => {
    const gotIt = Array.from(document.querySelectorAll('button')).find(b => /^(got it|我知道了|知道了)$/i.test((b.innerText || '').trim()));
    if (gotIt) gotIt.click();
  })()`);
  await sleep(500);

  const clickRes = await evalTab(cdp, sessionId, `((patterns) => {
    ${DEEP_DOM_JS}
    const regexes = patterns.map(p => new RegExp(p, 'i'));
    const btns = Array.from(document.querySelectorAll('button, [role="button"]')).filter(isVisible);
    const btn = btns.find(b => {
      const al = b.getAttribute('aria-label') || '';
      return regexes.some(re => re.test(al));
    });
    if (!btn) return { found: false };
    btn.scrollIntoView({ block: 'center' });
    btn.click();
    return { found: true, ariaLabel: btn.getAttribute('aria-label') || '', text: (btn.innerText || '').trim() };
  })(${JSON.stringify(labelPatterns)})`);

  if (!clickRes.found) {
    return { card: cardName, action: 'already_off_or_not_found' };
  }

  await sleep(2000);
  // Check if a menu or confirmation dialog popped up (Google often shows a dropdown "Turn off" vs "Turn off and delete activity", then a modal with "Pause" / "Turn off" / "Got it")
  const steps = [];
  for (let round = 0; round < 4; round++) {
    const state = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const url = location.href;
      const body = document.body?.innerText || '';
      const dialogs = Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"], [role="menu"]')).filter(isVisible);
      const scope = dialogs[dialogs.length - 1];
      if (!scope) return { url, hasPopup: false, bodyHead: body.slice(0, 300) };
      // Scroll inside dialog to activate Pause/Turn off button if needed
      const scrollables = Array.from(scope.querySelectorAll('*')).filter(el => el.scrollHeight > el.clientHeight + 20);
      for (const s of scrollables) s.scrollTop = s.scrollHeight;
      const items = Array.from(scope.querySelectorAll('button, [role="menuitem"], [role="button"]'))
        .filter(isVisible)
        .map(el => ({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute('role') || '',
          text: (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim(),
          disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
        }))
        .filter(i => i.text);
      return { url, hasPopup: true, popupRole: scope.getAttribute('role'), popupText: (scope.innerText || '').slice(0, 500), items };
    })()`);

    const gate = classifyGate(state.url, state.popupText || state.bodyHead);
    if (gate) {
      return { card: cardName, action: 'STOPPED_FOR_AUTH', gate, steps };
    }
    if (!state.hasPopup) break;

    // Pick safest non-destructive turn-off / pause / got-it action (prefer "Turn off" over "Turn off and delete")
    const clicked = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const dialogs = Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"], [role="menu"]')).filter(isVisible);
      const scope = dialogs[dialogs.length - 1];
      if (!scope) return null;
      const items = Array.from(scope.querySelectorAll('button, [role="menuitem"], [role="button"]'))
        .filter(el => isVisible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
      const priority = [
        /^(turn off|關閉|关闭)$/i,
        /^(pause|暫停|暂停)$/i,
        /^(got it|ok|確認|确认|我知道了|知道了|完成|done)$/i,
        /^(next|下一步|繼續|继续)$/i,
      ];
      for (const re of priority) {
        const m = items.find(el => re.test((el.innerText || el.textContent || '').trim()));
        if (m) { m.click(); return (m.innerText || m.textContent || '').trim(); }
      }
      // Secondary: button starting with Turn off / Pause but NOT delete
      const safe = items.find(el => {
        const t = (el.innerText || el.textContent || '').trim();
        return /(turn off|pause|關閉|暫停|关闭|暂停)/i.test(t) && !/(delete|刪除|删除|cancel|取消)/i.test(t);
      });
      if (safe) { safe.click(); return (safe.innerText || safe.textContent || '').trim(); }
      return null;
    })()`);

    steps.push({ round, popupRole: state.popupRole, clicked, available: state.items.map(i => i.text) });
    if (!clicked) break;
    await sleep(1800);
  }

  return { card: cardName, action: 'clicked_turn_off', button: clickRes.ariaLabel, steps };
}

async function stepGoogleActivity(cdp) {
  const baseUrl = `https://myactivity.google.com/activitycontrols?authuser=${encodeURIComponent(AUTHUSER)}`;
  const { targetId, sessionId } = await openReady(cdp, baseUrl, 3000, 20000);
  let keepTab = false;
  try {
    const readStatus = async () => evalTab(cdp, sessionId, `(() => {
      const txt = document.body?.innerText || '';
      const accountLabel = document.querySelector('a[aria-label*="@"], a[aria-label*="Google Account:"], a[aria-label*="Google 帳戶："], a[aria-label*="Google 账号："]')?.getAttribute('aria-label') || '';
      const btns = Array.from(document.querySelectorAll('button, [role="button"]'))
        .map(b => ({ label: b.getAttribute('aria-label') || '', text: (b.innerText || '').trim() }))
        .filter(b => b.label || b.text);
      const hasTurnOffWebApp = btns.some(b => /turn off web & app activity|關閉網路和應用程式活動|关闭网络和应用活动/i.test(b.label));
      const hasTurnOffSearchPers = btns.some(b => /stop getting personalized experiences in search services|停止.*搜尋服務個人化|停止.*搜索服务个性化/i.test(b.label));
      const hasTurnOffTimeline = btns.some(b => /turn off (location history|timeline)|關閉(位置記錄|時間軸)|关闭(位置记录|时间轴)/i.test(b.label));
      return {
        url: location.href,
        accountLabel,
        webAppOn: hasTurnOffWebApp,
        searchPersonalizationOn: hasTurnOffSearchPers,
        timelineCardOn: hasTurnOffTimeline,
        bodyPreview: txt.slice(0, 1200),
      };
    })()`);

    const before = await readStatus();
    const gate = classifyGate(before.url, before.bodyPreview);
    if (gate) {
      keepTab = KEEP_LOGIN_TABS;
      return { status: gate, url: before.url, keepTabOpen: keepTab };
    }

    const actions = [];
    if (MODE_APPLY) {
      if (before.webAppOn) {
        actions.push(await turnOffGoogleControl(
          cdp, sessionId,
          ['turn off web & app activity', '關閉網路和應用程式活動', '关闭网络和应用活动'],
          'Web & App Activity'
        ));
      }
      if (before.searchPersonalizationOn) {
        actions.push(await turnOffGoogleControl(
          cdp, sessionId,
          ['stop getting personalized experiences in search services', '停止.*搜尋服務個人化', '停止.*搜索服务个性化'],
          'Search Services Personalization'
        ));
      }
      if (before.timelineCardOn) {
        actions.push(await turnOffGoogleControl(
          cdp, sessionId,
          ['turn off (location history|timeline)', '關閉(位置記錄|時間軸)', '关闭(位置记录|时间轴)'],
          'Timeline / Location History'
        ));
      }
      await sleep(1500);
    }

    const after = await readStatus();

    // Also check dedicated Timeline / Location History URL
    const tlTab = await openReady(cdp, `https://myactivity.google.com/activitycontrols?settings=location&authuser=${encodeURIComponent(AUTHUSER)}`, 2500, 18000);
    let timelineCheck;
    try {
      const tlState = await evalTab(cdp, tlTab.sessionId, `(() => {
        const txt = document.body?.innerText || '';
        const turnOffBtn = Array.from(document.querySelectorAll('button, [role="button"]'))
          .find(b => /turn off (location history|timeline)|關閉(位置記錄|時間軸)|关闭(位置记录|时间轴)/i.test(b.getAttribute('aria-label') || ''));
        return {
          url: location.href,
          isTimelinePage: /timeline|location history|時間軸|位置記錄|时间轴|位置记录/i.test(txt),
          timelineOn: !!turnOffBtn,
          preview: txt.slice(0, 900),
        };
      })()`);
      if (MODE_APPLY && tlState.timelineOn) {
        const res = await turnOffGoogleControl(
          cdp, tlTab.sessionId,
          ['turn off (location history|timeline)', '關閉(位置記錄|時間軸)', '关闭(位置记录|时间轴)'],
          'Timeline (dedicated page)'
        );
        actions.push(res);
      }
      timelineCheck = {
        url: tlState.url,
        isTimelinePage: tlState.isTimelinePage,
        timelineWasOn: tlState.timelineOn,
        summary: tlState.preview.split('\n').slice(0, 12).join(' | '),
      };
    } finally {
      await closeTab(cdp, tlTab.targetId);
    }

    const allOff = !after.webAppOn && !after.searchPersonalizationOn && !after.timelineCardOn && !timelineCheck.timelineWasOn;
    return {
      status: allOff ? 'PASS' : (MODE_CHECK ? 'NEEDS_ACTION' : 'PARTIAL'),
      account: redactEmail(after.accountLabel.replace(/\s+/g, ' ').trim()),
      before: {
        webAppOn: before.webAppOn,
        searchPersonalizationOn: before.searchPersonalizationOn,
        timelineCardOn: before.timelineCardOn,
      },
      after: {
        webAppOn: after.webAppOn,
        searchPersonalizationOn: after.searchPersonalizationOn,
        timelineCardOn: after.timelineCardOn,
      },
      timelineCheck,
      actions,
    };
  } finally {
    if (!keepTab) await closeTab(cdp, targetId);
  }
}

// 5. Meta Accounts Center (Facebook & Instagram)
async function stepMetaSite(cdp, label, url) {
  const { targetId, sessionId } = await openReady(cdp, url, 3500, 20000);
  let keepTab = false;
  try {
    const state = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const txt = (document.body?.innerText || '').slice(0, 3000);
      const controls = Array.from(document.querySelectorAll('a, button, [role="link"], [role="button"]'))
        .filter(isVisible)
        .map(el => ({
          text: (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120),
          ariaLabel: el.getAttribute('aria-label') || '',
          href: el.getAttribute('href') || '',
        }))
        .filter(c => c.text || c.ariaLabel)
        .slice(0, 50);
      return { url: location.href, title: document.title, bodyText: txt, controls };
    })()`);

    const gate = classifyGate(state.url, state.bodyText);
    if (gate) {
      keepTab = KEEP_LOGIN_TABS;
      return {
        site: label,
        status: gate,
        url: state.url.split('?')[0],
        keepTabOpen: keepTab,
        userActionRequired: gate === 'CAPTCHA_OR_CHALLENGE'
          ? `${label} 觸發安全驗證／reCAPTCHA，請在瀏覽器手動完成登入與驗證後重跑腳本。`
          : `${label} 尚未登入，請在瀏覽器手動登入後重跑腳本（如不使用網頁版 ${label} 亦可略過）。`,
      };
    }

    // Logged in to Accounts Center:
    // 2026 UI: "Activity from other businesses" / "来自其他商企的动态" / "來自其他商企的動態"
    // Legacy UI: "Your activity off Meta technologies" / "Meta 技術之外的動態" / "站外動態"
    const OFF_META_RE_STR = 'activity from other businesses|来自其他商企的动态|來自其他商企的動態|activity off meta|meta 技術之外|meta 技术之外|站外';
    const hasOffMeta = state.controls.some(c => new RegExp(OFF_META_RE_STR, 'i').test(c.text + ' ' + c.ariaLabel));
    const hasLocationPerm = state.controls.some(c => /location|位置|device permissions|裝置權限|设备权限/i.test(c.text + ' ' + c.ariaLabel));

    let offMetaResult = { found: hasOffMeta, mode: MODE_APPLY ? 'apply' : 'check_only' };
    if (hasOffMeta) {
      const clickedOffMeta = await evalTab(cdp, sessionId, `(() => {
        ${DEEP_DOM_JS}
        const re = /${OFF_META_RE_STR}/i;
        const el = Array.from(document.querySelectorAll('a, button, [role="link"], [role="button"]'))
          .filter(isVisible)
          .find(e => re.test(((e.innerText || e.textContent || '') + ' ' + (e.getAttribute('aria-label') || '')).trim()));
        if (el) { el.click(); return (el.innerText || el.getAttribute('aria-label') || '').trim(); }
        return null;
      })()`);
      await sleep(3000);

      const inspectDialog = async () => evalTab(cdp, sessionId, `(() => {
        ${DEEP_DOM_JS}
        const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isVisible);
        const scope = dialogs[dialogs.length - 1] || document.body;
        const txt = (scope.innerText || '').trim();
        const radios = Array.from(scope.querySelectorAll('input[type="radio"], [role="radio"]')).map(r => {
          const parentText = (r.closest('label, [role="listitem"], div')?.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 140);
          return {
            tag: r.tagName.toLowerCase(),
            checked: !!r.checked || r.getAttribute('aria-checked') === 'true',
            ariaLabel: r.getAttribute('aria-label') || '',
            parentText,
          };
        });
        // Heuristic: check which option sits immediately before "Your current experience" / "你当前的体验" / "你目前的體驗"
        const lines = txt.split(/\\n+/).map(s => s.trim()).filter(Boolean);
        let currentExperienceOption = null;
        for (let i = 1; i < lines.length; i++) {
          if (/^(your current experience|你当前的体验|你目前的體驗|你的目前體驗)$/i.test(lines[i])) {
            currentExperienceOption = lines[i - 1];
            break;
          }
        }
        const isDisallowCurrent = currentExperienceOption
          ? /(don't allow|do not allow|不允许|不允許|disconnect|中断|中斷)/i.test(currentExperienceOption)
          : radios.some(r => r.checked && /(don't allow|do not allow|不允许|不允許|disconnect|中断|中斷)/i.test(r.parentText + ' ' + r.ariaLabel));
        const hasLegacyManageFuture = /manage future activity|管理未来动态|管理未來動態/i.test(txt);
        return {
          url: location.href.split('?')[0],
          currentExperienceOption,
          isDisallowCurrent,
          hasLegacyManageFuture,
          radios,
          preview: txt.slice(0, 1200),
        };
      })()`);

      const beforeDlg = await inspectDialog();
      offMetaResult.entryClicked = clickedOffMeta;
      offMetaResult.beforeOption = beforeDlg.currentExperienceOption;
      offMetaResult.beforeDisallowed = beforeDlg.isDisallowCurrent;

      if (MODE_APPLY && !beforeDlg.isDisallowCurrent) {
        if (beforeDlg.hasLegacyManageFuture) {
          // Legacy flow: Manage future activity -> Disconnect future activity -> Continue -> Confirm
          await evalTab(cdp, sessionId, `(() => {
            ${DEEP_DOM_JS}
            const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isVisible);
            const scope = dialogs[dialogs.length - 1] || document.body;
            const el = Array.from(scope.querySelectorAll('a, button, [role="link"], [role="button"]'))
              .filter(isVisible)
              .find(e => /manage future activity|管理未來動態|管理未来动态/i.test((e.innerText || e.textContent || '').trim()));
            if (el) el.click();
          })()`);
          await sleep(2500);
        }

        // Select the "Don't allow us to use this activity..." / "不允许我们使用此动态..." / "Disconnect future activity" radio option
        const selectRes = await evalTab(cdp, sessionId, `(() => {
          ${DEEP_DOM_JS}
          const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isVisible);
          const scope = dialogs[dialogs.length - 1] || document.body;
          const disallowRe = /(don't allow us to use this activity|do not allow|不允许我们使用此动态|不允許我們使用此動態|disconnect future activity|中斷連結未來動態|断开未来动态)/i;

          // Strategy 1: radio inputs / role=radio inside their OWN single-radio row container
          const radios = Array.from(scope.querySelectorAll('input[type="radio"], [role="radio"]'));
          for (const r of radios) {
            let box = r.parentElement;
            let bestBox = null;
            for (let depth = 0; depth < 8 && box && box !== scope; depth++) {
              const radioCount = box.querySelectorAll('input[type="radio"], [role="radio"]').length;
              if (radioCount > 1) break;
              const t = (box.innerText || '').trim();
              if (t) bestBox = box;
              if (disallowRe.test(t) && t.length < 220) {
                r.scrollIntoView({ block: 'center' });
                box.click();
                r.click();
                return { clicked: true, strategy: 'radio_single_row', text: t.replace(/\\s+/g, ' ').slice(0, 120) };
              }
              box = box.parentElement;
            }
          }

          // Strategy 2: leaf element with exact disallow label text
          const allEls = Array.from(scope.querySelectorAll('*')).filter(el => isVisible(el));
          const leaf = allEls.find(el => {
            const t = (el.innerText || '').trim();
            return disallowRe.test(t) && t.length < 120 && Array.from(el.children).every(c => !disallowRe.test((c.innerText || '').trim()));
          });
          if (leaf) {
            const target = leaf.closest('label, [role="radio"], [role="button"], [tabindex]') || leaf;
            target.scrollIntoView({ block: 'center' });
            target.click();
            return { clicked: true, strategy: 'text_leaf', text: (leaf.innerText || '').trim() };
          }
          return { clicked: false };
        })()`);
        offMetaResult.selectRes = selectRes;
        await sleep(1500);

        // Click Confirm / Continue buttons (up to 3 rounds in case of multi-step confirm modal)
        const confirmClicks = [];
        for (let round = 0; round < 3; round++) {
          const btnClicked = await evalTab(cdp, sessionId, `(() => {
            ${DEEP_DOM_JS}
            const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isVisible);
            const scope = dialogs[dialogs.length - 1] || document.body;
            const btns = Array.from(scope.querySelectorAll('button, [role="button"]'))
              .filter(el => isVisible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
            const priority = [
              /^(confirm|确认|確認)$/i,
              /^(continue|继续|繼續)$/i,
              /^(disconnect|断开|中斷連結|保存|save|done|完成)$/i,
            ];
            for (const re of priority) {
              const m = btns.find(el => re.test((el.innerText || el.textContent || '').trim()));
              if (m) {
                m.scrollIntoView({ block: 'center' });
                m.click();
                return (m.innerText || m.textContent || '').trim();
              }
            }
            return null;
          })()`);
          if (!btnClicked) break;
          confirmClicks.push(btnClicked);
          await sleep(2200);
          // Check if Meta triggered re-authentication / password modal
          const checkAuth = await evalTab(cdp, sessionId, `({ url: location.href, body: (document.body?.innerText || '').slice(0, 1000) })`);
          const authGate = classifyGate(checkAuth.url, checkAuth.body);
          if (authGate) {
            keepTab = KEEP_LOGIN_TABS;
            offMetaResult.stoppedForAuth = authGate;
            break;
          }
        }
        offMetaResult.confirmClicks = confirmClicks;

        // Re-navigate to info_and_permissions -> activity_from_other_businesses to verify persisted state
        if (!offMetaResult.stoppedForAuth) {
          await cdp.send('Page.navigate', { url: `${url.replace(/\/$/, '')}/activity_from_other_businesses/` }, sessionId);
          await sleep(3500);
          const afterDlg = await inspectDialog();
          offMetaResult.afterOption = afterDlg.currentExperienceOption;
          offMetaResult.afterDisallowed = afterDlg.isDisallowCurrent;
          if (!afterDlg.isDisallowCurrent) {
            offMetaResult.afterPreview = afterDlg.preview.slice(0, 600);
          }
        }
      } else {
        offMetaResult.afterOption = beforeDlg.currentExperienceOption;
        offMetaResult.afterDisallowed = beforeDlg.isDisallowCurrent;
      }
    }

    const finalPass = offMetaResult.afterDisallowed === true;
    return {
      site: label,
      status: offMetaResult.stoppedForAuth ? offMetaResult.stoppedForAuth : (finalPass ? 'PASS' : (MODE_CHECK ? 'NEEDS_ACTION' : 'CHECK_REQUIRED')),
      url: state.url.split('?')[0],
      hasOffMeta,
      hasLocationPerm,
      offMetaResult,
    };
  } finally {
    if (!keepTab) await closeTab(cdp, targetId);
  }
}

// 5.5 Precisely clear Claude / Anthropic / portal.anthropic.com cookies & site storage (never touches other sites)
async function stepClearClaudeSiteData(cdp) {
  const TARGET_DOMAINS = [
    'claude.ai',
    'anthropic.com',
    'portal.anthropic.com',
    'console.anthropic.com',
    'platform.claude.com',
  ];
  const TARGET_ORIGINS = [
    'https://claude.ai',
    'https://www.claude.ai',
    'https://anthropic.com',
    'https://www.anthropic.com',
    'https://portal.anthropic.com',
    'https://console.anthropic.com',
    'https://platform.claude.com',
  ];
  const matchesTargetDomain = (domain) => {
    const d = String(domain || '').toLowerCase().replace(/^\./, '');
    return TARGET_DOMAINS.some((t) => d === t || d.endsWith('.' + t));
  };

  let targetId = null;
  try {
    const created = await cdp.send('Target.createTarget', { url: 'about:blank' });
    targetId = created.targetId;
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Network.enable', {}, sessionId);

    const { cookies = [] } = await cdp.send('Storage.getCookies', {});
    const targetCookies = cookies.filter((c) => matchesTargetDomain(c.domain));

    let deletedCookies = 0;
    const deletedNames = new Set();
    if (!MODE_CHECK) {
      for (const c of targetCookies) {
        try {
          await cdp.send('Network.deleteCookies', {
            name: c.name,
            domain: c.domain,
            path: c.path || '/',
          }, sessionId);
          deletedCookies += 1;
          deletedNames.add(`${c.domain}:${c.name}`);
        } catch {}
      }
    }

    const clearedOrigins = [];
    if (!MODE_CHECK) {
      for (const origin of TARGET_ORIGINS) {
        try {
          await cdp.send('Storage.clearDataForOrigin', {
            origin,
            storageTypes: 'cookies,local_storage,indexeddb,cache_storage,service_workers,shader_cache',
          });
          clearedOrigins.push(origin);
        } catch {}
      }
    }

    const { cookies: afterCookies = [] } = await cdp.send('Storage.getCookies', {});
    const remainingCount = afterCookies.filter((c) => matchesTargetDomain(c.domain)).length;

    return {
      status: MODE_CHECK ? (targetCookies.length === 0 ? 'PASS' : 'NEEDS_ACTION') : (remainingCount === 0 ? 'PASS' : 'WARN'),
      foundCookies: targetCookies.length,
      deletedCookies,
      remainingCookies: remainingCount,
      clearedOriginsCount: clearedOrigins.length,
      highlightedCleared: Array.from(deletedNames).filter((x) => /ajs_anonymous_id|anthropic-device-id|sessionKey/i.test(x)),
      note: MODE_CHECK
        ? `偵測到 ${targetCookies.length} 條 Claude/Anthropic 瀏覽器 Cookie（不影響其他網站）。`
        : `已精準清除 ${deletedCookies} 條 Claude/Anthropic Cookie 與 ${clearedOrigins.length} 個站點（含 portal.anthropic.com）的 LocalStorage/IndexedDB，未觸碰其他網站。`,
    };
  } finally {
    if (targetId) await closeTab(cdp, targetId);
  }
}

// 6. Best-effort automatic disable of chrome://inspect/#remote-debugging + port verification
async function stepDisableRemoteDebugging(cdp) {
  let host = '127.0.0.1';
  let port = 9222;
  try {
    const u = new URL(WS_URL);
    host = u.hostname || '127.0.0.1';
    port = Number(u.port) || 9222;
  } catch {}

  let targetId = null;
  let createdTab = false;
  let toggleAttempted = false;
  let toggleError = null;

  try {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const existing = targetInfos.find(t => t.type === 'page' && (t.url || '').startsWith('chrome://inspect'));
    if (existing) {
      targetId = existing.targetId;
    } else {
      const created = await cdp.send('Target.createTarget', { url: 'chrome://inspect/#remote-debugging' });
      targetId = created.targetId;
      createdTab = true;
      await sleep(2000);
    }

    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Runtime.enable', {}, sessionId);
    // Navigate hash if needed
    await evalTab(cdp, sessionId, `(() => {
      if (location.hash !== '#remote-debugging') location.hash = '#remote-debugging';
    })()`);
    await sleep(600);

    const clickResult = await evalTab(cdp, sessionId, `(() => {
      ${DEEP_DOM_JS}
      const toggles = collectDeep(document, el =>
        (el.tagName === 'INPUT' && el.type === 'checkbox') ||
        el.tagName === 'CR-TOGGLE' ||
        el.tagName === 'CR-CHECKBOX' ||
        el.getAttribute?.('role') === 'switch' ||
        el.getAttribute?.('role') === 'checkbox'
      );
      const match = toggles.find(el => {
        const checked = el.checked === true || el.getAttribute('aria-checked') === 'true';
        if (!checked) return false;
        const ctx = ((el.id || '') + ' ' + (el.getAttribute('aria-label') || '') + ' ' + (el.closest('label, div, section, li')?.innerText || '')).toLowerCase();
        return /remote.?debug|遠端偵錯|远程调试|browser instance|瀏覽器執行個體|浏览器实例/.test(ctx);
      });
      if (!match) return { found: false, candidateCount: toggles.length };
      // Defer click slightly so CDP evaluate returns cleanly before Chrome tears down port 9222
      setTimeout(() => {
        try { match.click(); } catch {}
      }, 120);
      return { found: true, tag: match.tagName, id: match.id || '' };
    })()`);

    toggleAttempted = !!clickResult?.found;
  } catch (err) {
    toggleError = err.message;
  }

  // Close our CDP socket and wait for Chrome to tear down the listener
  cdp.close();
  await sleep(1800);
  const stillOpen = await isTcpPortOpen(host, port);

  if (!stillOpen) {
    const closedInspectTab = closeInspectTabsInMainChrome();
    return {
      status: 'PASS',
      portClosed: true,
      toggleAttempted,
      closedInspectTab,
      note: `本機除錯端口 ${host}:${port} 已自動關閉並驗證釋放。`,
    };
  }

  // Fallback: port is still open (e.g. Chrome blocked CDP self-toggle); bring inspect tab to front for 1-click disable
  try { openRemoteDebuggingTab(); } catch {}
  return {
    status: 'MANUAL_CLOSE_REQUIRED',
    portClosed: false,
    toggleAttempted,
    ...(toggleError ? { error: toggleError } : {}),
    ...(createdTab ? { createdInspectTab: true } : {}),
    note: `Chrome 基於安全機制未允許透過遠端除錯自行關閉自身端口（${host}:${port} 仍在監聽）；已將 chrome://inspect/#remote-debugging 切至前景，請取消勾選「Allow remote debugging for this browser instance」完成收尾。`,
  };
}

async function main() {
  const cdp = await CDP.connect(WS_URL);
  const report = {
    mode: MODE_DISABLE_DEBUG
      ? 'disable-debug'
      : (MODE_CLEAR_CLAUDE_ONLY ? 'clear-claude-only' : (MODE_APPLY ? 'apply' : 'check-only')),
    authuser: AUTHUSER,
    timestamp: new Date().toISOString(),
    steps: {},
  };

  let closedByDisable = false;
  try {
    if (MODE_DISABLE_DEBUG) {
      report.steps.remoteDebuggingCleanup = await stepDisableRemoteDebugging(cdp);
      closedByDisable = true;
      console.log(JSON.stringify(report, null, 2));
      return;
    }

    if (CLEAR_CLAUDE_SITE_DATA) {
      report.steps.claudeBrowserSiteData = await stepClearClaudeSiteData(cdp);
    }

    if (!MODE_CLEAR_CLAUDE_ONLY) {
      if (!ONLY_META) {
        report.steps.chromePolicy = await stepChromePolicy(cdp);
        report.steps.chromeLocation = await stepChromeLocationSettings(cdp);
        report.steps.googleSearchRegion = await stepGoogleSearchRegion(cdp);
        report.steps.googleActivity = await stepGoogleActivity(cdp);
      }
      if (!SKIP_META) {
        report.steps.metaFacebook = await stepMetaSite(cdp, 'Facebook', 'https://accountscenter.facebook.com/info_and_permissions');
        report.steps.metaInstagram = await stepMetaSite(cdp, 'Instagram', 'https://accountscenter.instagram.com/info_and_permissions');
      }
    }

    // Automatically attempt to disable remote debugging if --apply succeeded with no pending manual login/auth gates
    const hasPendingAuth = Object.values(report.steps).some(s =>
      s && ['LOGIN_REQUIRED', 'LOGIN_OR_REAUTH_REQUIRED', 'REAUTH_REQUIRED', 'CAPTCHA_OR_CHALLENGE'].includes(s.status)
    );
    if (MODE_APPLY && !KEEP_DEBUG_OPEN && !hasPendingAuth) {
      report.steps.remoteDebuggingCleanup = await stepDisableRemoteDebugging(cdp);
      closedByDisable = true;
    } else if (MODE_APPLY && hasPendingAuth) {
      report.steps.remoteDebuggingCleanup = {
        status: 'DEFERRED',
        portClosed: false,
        note: '尚有帳號需手動登入／驗證，暫時保留遠端除錯端口以便補跑；全部完成後執行 --disable-debug 或手動取消勾選即可。',
      };
    }

    console.log(JSON.stringify(report, null, 2));
  } finally {
    if (!closedByDisable) cdp.close();
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ fatal: err.message }, null, 2));
  process.exit(1);
});
