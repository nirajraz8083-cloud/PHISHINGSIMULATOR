/* app.js - user interface: tabs, checker, tips, quiz, history, admin.
   Data is kept in localStorage (this browser only). */

const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => Math.random().toString(36).slice(2, 9);
const fmtTime = t => new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

/* ---------- storage (safe even if the browser blocks it) ---------- */
const mem = {};
const Store = {
  get(k, def) { try { const v = localStorage.getItem(k); return v === null ? (k in mem ? mem[k] : def) : JSON.parse(v); } catch (e) { return k in mem ? mem[k] : def; } },
  set(k, v) { mem[k] = v; try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* ignore */ } }
};
const getTips = () => Store.get('pas_tips', DEFAULT_TIPS);
const getQuiz = () => Store.get('pas_quiz_q', DEFAULT_QUIZ);
const getScans = () => Store.get('pas_scans', []);
const getScores = () => Store.get('pas_scores', []);
let user = Store.get('pas_user', 'Guest');

/* ---------- tabs ---------- */
const VIEWS = ['checker', 'tips', 'quiz', 'history', 'admin'];
function show(view) {
  if (!VIEWS.includes(view)) view = 'checker';
  VIEWS.forEach(v => { $('#view-' + v).hidden = v !== view; });
  $$('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.view === view));
  if (view === 'tips') renderTips();
  if (view === 'quiz') renderQuizIntro();
  if (view === 'history') renderHistory();
  if (view === 'admin') renderAdmin();
}
$$('.tabs button').forEach(b => b.addEventListener('click', () => { location.hash = b.dataset.view; }));
window.addEventListener('hashchange', () => show(location.hash.slice(1)));

/* ---------- user ---------- */
function renderUser() { $('#userName').textContent = user; }
$('#signInBtn').onclick = () => { $('#nameInput').value = user === 'Guest' ? '' : user; $('#signInDialog').showModal(); };
$('#signInForm').addEventListener('submit', e => {
  if (e.submitter && e.submitter.value === 'ok') {
    user = $('#nameInput').value.trim() || 'Guest'; Store.set('pas_user', user); renderUser();
    show(location.hash.slice(1));
  }
});
$('#guestBtn').onclick = () => { user = 'Guest'; Store.set('pas_user', user); renderUser(); $('#signInDialog').close(); show(location.hash.slice(1)); };

/* ---------- checker ---------- */
let mode = 'link';
const PLACEHOLDER = {
  link: 'Paste a link, e.g. http://paypa1-secure-login.xyz/verify',
  email: 'Paste the e-mail here: headers (From, Reply-To, Authentication-Results), then a blank line, then the body.'
};
$$('.seg button').forEach(b => b.onclick = () => {
  mode = b.dataset.mode;
  $$('.seg button').forEach(x => x.classList.toggle('on', x === b));
  $('#input').placeholder = PLACEHOLDER[mode];
  $('#input').rows = mode === 'email' ? 12 : 4;
  $('#result').innerHTML = '';
});
$('#input').rows = 4;
$('#clearBtn').onclick = () => { $('#input').value = ''; $('#result').innerHTML = ''; $('#input').focus(); };
const useSample = key => () => { $('#input').value = SAMPLES[(mode === 'link' ? 'link' : 'email') + key]; runCheck(); };
$('#sampleBad').onclick = useSample('Phish');
$('#sampleGood').onclick = useSample('Safe');
$('#checkBtn').onclick = runCheck;

function runCheck() {
  const text = $('#input').value;
  if (!text.trim()) { $('#result').innerHTML = '<div class="card"><p class="err">Please paste something to check first.</p></div>'; return; }
  const r = Checker.analyze(mode, text);
  if (r.error) { $('#result').innerHTML = `<div class="card"><p class="err">${esc(r.error)}</p></div>`; return; }
  const scans = getScans();
  scans.push({ id: uid(), user, time: Date.now(), mode, snippet: text.trim().replace(/\s+/g, ' ').slice(0, 70), verdict: r.verdict, score: r.score, flags: r.flags.map(f => f.id) });
  Store.set('pas_scans', scans.slice(-200));
  $('#result').innerHTML = renderResult(r);
  $('#result').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

const VERDICT_TEXT = {
  Safe: 'No warning signs were found by the built-in checks. Stay careful: this is not a guarantee.',
  Suspicious: 'Some warning signs were found. Do not click, reply or share anything until you verify through an official channel.',
  Phishing: 'This looks like phishing. Do not click links, open attachments or share any information. Delete it and report it.'
};
function renderResult(r) {
  const flags = r.flags.map(f => `
    <details class="flag" open>
      <summary>${esc(f.title)} <span>+${f.weight} risk</span></summary>
      <div class="body">
        ${f.details.map(d => `<div class="found">${esc(d)}</div>`).join('<br>')}
        <p><strong>Why was this flagged?</strong> ${esc(f.why)}</p>
        <p><strong>What to do:</strong> ${esc(f.action)}</p>
      </div>
    </details>`).join('');
  const i = r.info, rows = [];
  if (i.sender) rows.push(['Sender', i.sender]);
  if (i.replyTo) rows.push(['Reply-To', i.replyTo]);
  if (i.auth) rows.push(['SPF / DKIM / DMARC', `${i.auth.spf} / ${i.auth.dkim} / ${i.auth.dmarc}`]);
  if (i.urls.length) rows.push(['Links found', i.urls.map(u => u.url).join('\n')]);
  if (i.domains.length) rows.push(['Real domains', i.domains.join(', ')]);
  return `
  <div class="card">
    <div class="verdict">
      <span class="badge v-${r.verdict}">${r.verdict}</span>
      <div class="meter" role="img" aria-label="Risk score ${r.score} out of 100"><i class="${r.verdict}" style="width:${Math.max(r.score, 3)}%"></i></div>
      <span class="score">${r.score} / 100</span>
    </div>
    <p>${VERDICT_TEXT[r.verdict]}</p>
    ${r.notes.map(n => `<div class="note">${esc(n)}</div>`).join('')}
    ${rows.length ? `<dl class="kv">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd style="white-space:pre-line">${esc(v)}</dd>`).join('')}</dl>` : ''}
  </div>
  ${flags ? `<h2>Red flags found (${r.flags.length})</h2>${flags}` : ''}
  <p class="muted small-text">Score: Safe 0-19, Suspicious 20-49, Phishing 50+. These checks work offline on the text you pasted. They do not replace reputation services such as VirusTotal or Google Safe Browsing.</p>`;
}

/* ---------- tips ---------- */
const CATS = { email: 'In e-mails', sms: 'In SMS messages', website: 'On websites', after: 'If it already happened' };
function renderTips() {
  const tips = getTips();
  $('#tipsBox').innerHTML = Object.entries(CATS).map(([k, label]) => {
    const list = tips.filter(t => t.cat === k);
    return list.length ? `<div class="card"><h2>${label}</h2><ul class="tips">${list.map(t => `<li>${esc(t.text)}</li>`).join('')}</ul></div>` : '';
  }).join('') || '<p class="empty">No tips yet.</p>';
}

/* ---------- quiz ---------- */
let qz = null;
function renderQuizIntro() {
  const qs = getQuiz(), mine = getScores().filter(s => s.user === user), last = mine[mine.length - 1];
  qz = null;
  $('#quizBox').innerHTML = `<div class="card">
    <h2>${qs.length} questions</h2>
    <p>Read each message and choose <strong>Genuine</strong> or <strong>Phishing</strong>. You will see the reason after every answer.</p>
    ${last ? `<p class="muted">Your last score: ${last.score} / ${last.total} (${fmtTime(last.time)})</p>` : ''}
    ${qs.length ? '<button class="btn" id="startQuiz">Start quiz</button>' : '<p class="empty">The administrator has not added any questions.</p>'}
  </div>`;
  if (qs.length) $('#startQuiz').onclick = () => { qz = { i: 0, score: 0, log: [], qs: getQuiz() }; renderQuestion(); };
}
function renderQuestion() {
  const q = qz.qs[qz.i];
  $('#quizBox').innerHTML = `<div class="card">
    <div class="progress"><i style="width:${(qz.i / qz.qs.length) * 100}%"></i></div>
    <span class="pill">${esc(q.channel)}</span> <span class="muted small-text">Question ${qz.i + 1} of ${qz.qs.length}</span>
    <div class="msg">${esc(q.text)}</div>
    <div class="choices"><button class="btn ghost" data-a="genuine">Genuine</button><button class="btn ghost" data-a="phishing">Phishing</button></div>
    <div id="fb"></div></div>`;
  $$('.choices button').forEach(b => b.onclick = () => answer(b.dataset.a));
}
function answer(a) {
  const q = qz.qs[qz.i], ok = a === q.answer;
  if (ok) qz.score++;
  qz.log.push({ q, ok, a });
  $$('.choices button').forEach(b => { b.disabled = true; if (b.dataset.a === q.answer) b.classList.remove('ghost'); });
  const last = qz.i === qz.qs.length - 1;
  $('#fb').innerHTML = `<div class="fb ${ok ? 'ok' : 'no'}"><strong>${ok ? 'Correct' : 'Not quite'}.</strong> This message is <strong>${q.answer}</strong>.<p>${esc(q.why)}</p></div>
    <div class="row"><button class="btn" id="nextBtn">${last ? 'See my score' : 'Next question'}</button></div>`;
  $('#nextBtn').onclick = () => { qz.i++; last ? finishQuiz() : renderQuestion(); };
  $('#nextBtn').focus();
}
function finishQuiz() {
  const total = qz.qs.length, scores = getScores();
  scores.push({ user, time: Date.now(), score: qz.score, total });
  Store.set('pas_scores', scores.slice(-200));
  const pct = Math.round(qz.score / total * 100);
  const msg = pct === 100 ? 'Perfect! You spotted everything.' : pct >= 70 ? 'Good work. Read the explanations for the ones you missed.' : 'Keep practising. Read the Tips page and try again.';
  $('#quizBox').innerHTML = `<div class="card"><p class="big">${qz.score} / ${total}</p><p>${msg}</p>
    <h2>Review</h2><ol class="review">${qz.log.map(l => `<li><strong>${l.ok ? 'Correct' : 'Wrong'}</strong> (${l.q.answer}) - ${esc(l.q.why)}</li>`).join('')}</ol>
    <div class="row"><button class="btn" id="again">Try again</button><button class="btn ghost" id="toTips">Read the tips</button></div></div>`;
  $('#again').onclick = renderQuizIntro;
  $('#toTips').onclick = () => { location.hash = 'tips'; };
}

/* ---------- history ---------- */
function renderHistory() {
  const mine = getScans().filter(s => s.user === user).reverse(), sc = getScores().filter(s => s.user === user).reverse();
  $('#historyBox').innerHTML = (mine.length ? `<div class="card table-wrap"><table>
      <thead><tr><th>When</th><th>Type</th><th>Checked</th><th>Verdict</th><th>Score</th></tr></thead>
      <tbody>${mine.map(s => `<tr><td>${fmtTime(s.time)}</td><td>${s.mode === 'link' ? 'Link' : 'E-mail'}</td><td>${esc(s.snippet)}</td><td><span class="badge v-${s.verdict}">${s.verdict}</span></td><td>${s.score}</td></tr>`).join('')}</tbody></table>
      <div class="row"><button class="btn small danger" id="clearHist">Clear my history</button></div></div>`
    : '<div class="card empty">No scans yet. Use the Checker to run your first check.</div>')
    + (sc.length ? `<div class="card"><h2>Quiz scores</h2><table><tbody>${sc.map(s => `<tr><td>${fmtTime(s.time)}</td><td>${s.score} / ${s.total}</td></tr>`).join('')}</tbody></table></div>` : '');
  const b = $('#clearHist');
  if (b) b.onclick = () => { Store.set('pas_scans', getScans().filter(s => s.user !== user)); renderHistory(); };
}

/* ---------- admin (demo password only; real version uses server-side login) ---------- */
const ADMIN_PASSWORD = 'admin123';
const isAdmin = () => { try { return sessionStorage.getItem('pas_admin') === '1'; } catch (e) { return !!mem.admin; } };
const setAdmin = v => { mem.admin = v; try { v ? sessionStorage.setItem('pas_admin', '1') : sessionStorage.removeItem('pas_admin'); } catch (e) { /* ignore */ } };

function renderAdmin() {
  if (!isAdmin()) {
    $('#adminBox').innerHTML = `<div class="card"><h2>Administrator login</h2>
      <p class="muted small-text">Demo password: <code>admin123</code>. In the Flask version this is a real login checked on the server.</p>
      <label for="pw">Password</label><input id="pw" type="password" autocomplete="off">
      <p class="err" id="pwErr"></p><div class="row"><button class="btn" id="loginBtn">Log in</button></div></div>`;
    const go = () => { if ($('#pw').value === ADMIN_PASSWORD) { setAdmin(true); renderAdmin(); } else $('#pwErr').textContent = 'Wrong password.'; };
    $('#loginBtn').onclick = go; $('#pw').onkeydown = e => { if (e.key === 'Enter') go(); };
    return;
  }
  const scans = getScans(), scores = getScores(), tips = getTips(), qs = getQuiz();
  const count = v => scans.filter(s => s.verdict === v).length;
  const flagCount = {}; scans.forEach(s => s.flags.forEach(f => { flagCount[f] = (flagCount[f] || 0) + 1; }));
  const top = Object.entries(flagCount).sort((a, b) => b[1] - a[1]).slice(0, 8), max = top.length ? top[0][1] : 1;
  const avg = scores.length ? Math.round(scores.reduce((s, x) => s + x.score / x.total, 0) / scores.length * 100) + '%' : '-';

  $('#adminBox').innerHTML = `
  <div class="row" style="margin:0 0 12px"><span class="muted">Statistics cover every user of this browser.</span><span class="spacer"></span><button class="btn small ghost" id="logout">Log out</button></div>
  <div class="card"><h2>Statistics</h2>
    <div class="stats">
      <div class="stat"><b>${scans.length}</b>Total scans</div><div class="stat"><b>${count('Phishing')}</b>Phishing</div>
      <div class="stat"><b>${count('Suspicious')}</b>Suspicious</div><div class="stat"><b>${count('Safe')}</b>Safe</div>
      <div class="stat"><b>${scores.length}</b>Quiz attempts</div><div class="stat"><b>${avg}</b>Average quiz score</div>
    </div>
    <h3 style="margin-top:16px">Most common red flags</h3>
    <div class="bars">${top.length ? top.map(([id, n]) => `<div class="b"><div>${esc(Checker.RULES[id] ? Checker.RULES[id].title : id)}<div class="t"><i style="width:${n / max * 100}%"></i></div></div><b>${n}</b></div>`).join('') : '<p class="muted">No scans yet.</p>'}</div>
  </div>

  <div class="card"><h2>Manage tips (${tips.length})</h2>
    ${tips.map(t => `<div class="item"><div><span class="pill">${CATS[t.cat]}</span> ${esc(t.text)}</div><button class="btn small danger" data-deltip="${t.id}">Delete</button></div>`).join('') || '<p class="muted">None.</p>'}
    <label for="tipCat">Add a tip</label>
    <select id="tipCat">${Object.entries(CATS).map(([k, v]) => `<option value="${k}">${v}</option>`).join('')}</select>
    <textarea id="tipText" rows="2" placeholder="Write a short tip" style="margin-top:8px;font-family:inherit"></textarea>
    <div class="row"><button class="btn" id="addTip">Add tip</button></div>
  </div>

  <div class="card"><h2>Manage quiz questions (${qs.length})</h2>
    ${qs.map(q => `<div class="item"><div><span class="pill">${esc(q.channel)}</span> <strong>${q.answer}</strong><br><span class="muted small-text">${esc(q.text.slice(0, 110))}${q.text.length > 110 ? '…' : ''}</span></div><button class="btn small danger" data-delq="${q.id}">Delete</button></div>`).join('') || '<p class="muted">None.</p>'}
    <label for="qChannel">Add a question</label>
    <select id="qChannel"><option>SMS</option><option>E-mail</option><option>Website</option></select>
    <textarea id="qText" rows="3" placeholder="The (invented) message shown to the user" style="margin-top:8px"></textarea>
    <select id="qAns" style="margin-top:8px"><option value="phishing">Correct answer: Phishing</option><option value="genuine">Correct answer: Genuine</option></select>
    <textarea id="qWhy" rows="2" placeholder="Explanation shown after answering" style="margin-top:8px;font-family:inherit"></textarea>
    <div class="row"><button class="btn" id="addQ">Add question</button></div>
  </div>

  <div class="card"><h2>Reset</h2><p class="muted small-text">Clears scans, quiz scores and any edits to tips and questions in this browser.</p>
    <button class="btn danger" id="resetAll">Reset everything</button></div>`;

  $('#logout').onclick = () => { setAdmin(false); renderAdmin(); };
  $$('[data-deltip]').forEach(b => b.onclick = () => { Store.set('pas_tips', getTips().filter(t => t.id !== b.dataset.deltip)); renderAdmin(); });
  $$('[data-delq]').forEach(b => b.onclick = () => { Store.set('pas_quiz_q', getQuiz().filter(q => q.id !== b.dataset.delq)); renderAdmin(); });
  $('#addTip').onclick = () => {
    const text = $('#tipText').value.trim(); if (!text) return;
    Store.set('pas_tips', [...getTips(), { id: uid(), cat: $('#tipCat').value, text }]); renderAdmin();
  };
  $('#addQ').onclick = () => {
    const text = $('#qText').value.trim(), why = $('#qWhy').value.trim(); if (!text || !why) return;
    Store.set('pas_quiz_q', [...getQuiz(), { id: uid(), channel: $('#qChannel').value, text, answer: $('#qAns').value, why }]); renderAdmin();
  };
  $('#resetAll').onclick = () => {
    if (!confirm('Reset all data in this browser?')) return;
    ['pas_tips', 'pas_quiz_q', 'pas_scans', 'pas_scores'].forEach(k => { delete mem[k]; try { localStorage.removeItem(k); } catch (e) { /* ignore */ } });
    renderAdmin();
  };
}

/* ---------- start ---------- */
renderUser();
show(location.hash.slice(1));
