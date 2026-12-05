/* checker.js - the detection engine (no network needed).
   analyze(mode, text) -> { score, verdict, flags[], notes[], info }  */

const Checker = (() => {

  /* ---------- knowledge base ---------- */
  const BRANDS = {
    paypal: ['paypal.com'], google: ['google.com', 'google.co.in', 'gmail.com', 'youtube.com'],
    amazon: ['amazon.com', 'amazon.in', 'amazonaws.com'], microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
    apple: ['apple.com', 'icloud.com'], facebook: ['facebook.com', 'fb.com'], instagram: ['instagram.com'],
    netflix: ['netflix.com'], whatsapp: ['whatsapp.com'], linkedin: ['linkedin.com'], paytm: ['paytm.com'],
    phonepe: ['phonepe.com'], flipkart: ['flipkart.com'], irctc: ['irctc.co.in'],
    hdfc: ['hdfcbank.com', 'hdfc.com'], icici: ['icicibank.com', 'icicibank.in'],
    sbi: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com']
  };
  const FREE_MAIL = ['gmail.com', 'yahoo.com', 'yahoo.in', 'outlook.com', 'hotmail.com', 'rediffmail.com', 'proton.me', 'protonmail.com'];
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc'];
  const BAD_TLDS = ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'zip', 'work', 'support', 'loan', 'icu', 'monster'];
  const SLD = ['co.in', 'gov.in', 'org.in', 'ac.in', 'net.in', 'co.uk', 'com.au', 'com.br'];
  const URL_WORDS = ['login', 'signin', 'verify', 'update', 'secure', 'account', 'password', 'otp', 'kyc', 'confirm', 'banking', 'wallet'];

  const URGENT = ['urgent', 'immediately', 'within 24 hours', 'within 2 hours', 'last warning', 'final notice', 'act now',
    'expires today', 'account will be blocked', 'will be suspended', 'suspended', 'blocked today', 'verify now', 'limited time', 'asap'];
  const THREAT = ['legal action', 'arrest', 'penalty', 'permanent closure', 'closed permanently', 'terminate', 'lose access', 'blocked permanently'];
  const CREDS = ['password', 'otp', 'pin', 'cvv', 'card number', 'card details', 'net banking', 'login details', 'aadhaar', 'pan number', 'upi pin', 'verify your identity', 'confirm your identity'];
  const REWARD = ['you have won', 'lottery', 'lucky draw', 'prize', 'congratulations', 'cashback', 'free gift', 'claim now'];

  /* ---------- red flags: weight + plain-language explanation ("Why was this flagged?") ---------- */
  const RULES = {
    lookalike:   { title: 'Look-alike domain', weight: 40, why: 'The address copies a well-known brand with small changes (for example a number 1 instead of the letter l). This is the most common spoofing trick.', action: 'Do not open it. Type the real website address yourself.' },
    brandInUrl:  { title: 'Brand name used in a different domain', weight: 35, why: 'A famous name appears in the address, but the real domain belongs to someone else. The real domain is the part just before the first single "/".', action: 'Check the real domain. If it is not the brand\'s own, leave the page.' },
    ipHost:      { title: 'Link uses an IP address', weight: 30, why: 'Real services use names, not raw numbers like 185.220.101.7. Attackers use IP addresses to avoid being linked to a name.', action: 'Do not open links that start with numbers.' },
    atSign:      { title: '"@" inside the link', weight: 25, why: 'Everything before the "@" is ignored by the browser, so a link can start with a trusted-looking name and still go somewhere else.', action: 'Do not open it.' },
    punycode:    { title: 'Hidden special characters in the domain', weight: 25, why: 'The domain uses foreign-looking letters that can look identical to normal ones (an "xn--" address).', action: 'Type the address yourself instead of using the link.' },
    noHttps:     { title: 'Link is not using HTTPS', weight: 10, why: 'Without HTTPS the data you type is sent unprotected. Real login pages always use HTTPS.', action: 'Never enter passwords on an http:// page.' },
    badTld:      { title: 'Unusual domain ending', weight: 20, why: 'Endings such as .xyz, .top or .click are cheap and often used for throw-away phishing sites.', action: 'Be extra careful with unknown endings.' },
    shortener:   { title: 'Shortened link', weight: 10, why: 'A short link hides its real destination, so you cannot judge it before clicking.', action: 'Ask for the full link, or use a link-expander to see where it goes.' },
    manySub:     { title: 'Too many sub-domains', weight: 10, why: 'Long chains like login.secure.verify.example.com are used to push the real domain out of sight.', action: 'Read the domain from right to left.' },
    longUrl:     { title: 'Very long link', weight: 5, why: 'Very long links can hide the important part of the address.', action: 'Check the beginning of the domain carefully.' },
    urlWords:    { title: 'Sensitive words in the link', weight: 10, why: 'Words such as "login", "verify" or "secure" are added to make a fake page look official.', action: 'Judge a page by its real domain, not by the words in the link.' },
    linkMismatch:{ title: 'Link text does not match the real link', weight: 35, why: 'The visible text shows one address, but the link goes to another. This is a classic way to hide a fake site.', action: 'Do not click. Hover over links to see where they really go.' },
    spf:         { title: 'SPF check failed', weight: 25, why: 'SPF lists which servers may send mail for a domain. A fail means the message came from a server that is not allowed, a sign of spoofing.', action: 'Do not trust the sender.' },
    dkim:        { title: 'DKIM check failed', weight: 20, why: 'DKIM is a digital signature added by the real sender. A failed signature means the message may have been forged or changed.', action: 'Do not trust the sender.' },
    dmarc:       { title: 'DMARC check failed', weight: 20, why: 'DMARC tells receivers what to do when SPF and DKIM fail. A fail means the message does not truly come from the domain it claims.', action: 'Treat the message as spoofed.' },
    replyTo:     { title: 'From and Reply-To addresses differ', weight: 25, why: 'If you reply, your answer goes to a different address than the one that sent the mail. Scammers use this to collect replies.', action: 'Do not reply. Contact the company through its official website.' },
    displayName: { title: 'Sender name does not match the address', weight: 30, why: 'The display name claims to be a known company, but the e-mail address belongs to another domain. Display names are easy to fake.', action: 'Always check the address, not just the name.' },
    freeMail:    { title: 'Company message sent from a free mail address', weight: 20, why: 'Banks and companies use their own domain, not free services like Gmail.', action: 'Confirm by calling the official number.' },
    urgency:     { title: 'Urgent language', weight: 15, why: 'Attackers create pressure ("act now", "within 24 hours") so you do not have time to think.', action: 'Stop and verify through an official channel.' },
    threat:      { title: 'Threatening language', weight: 15, why: 'Threats such as account closure or legal action are used to scare you into acting.', action: 'Genuine organisations do not threaten you by message. Verify first.' },
    credentials: { title: 'Asks for passwords, OTP or card details', weight: 25, why: 'No bank or service will ask for these in a message. Anyone who asks for them wants to take over your account.', action: 'Never share them. Report the message.' },
    reward:      { title: 'Prize or reward offered', weight: 15, why: 'Surprise prizes, refunds or cashback are bait. The "fee" to claim them is the real scam.', action: 'If you did not enter a contest, you did not win.' },
    payment:     { title: 'Asks you to pay a fee', weight: 30, why: 'Small "processing", "customs" or "claim" fees are a common trick to steal card or UPI details, or to start a bigger scam.', action: 'Never pay a fee to receive a prize, refund or parcel. Check the courier or shop in its official app.' },
    greeting:    { title: 'Generic greeting', weight: 5, why: 'Mass-sent scams do not know your name and use "Dear Customer". Your real bank usually knows who you are.', action: 'Be careful when the message does not address you by name.' },
    attachment:  { title: 'Risky attachment type', weight: 20, why: 'Files like .exe, .zip, .html or Office macros can install malware or open a fake login page.', action: 'Do not open unexpected attachments.' }
  };

  /* ---------- helpers ---------- */
  function lev(a, b) {            // Levenshtein distance
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++)
      for (let j = 1; j <= b.length; j++)
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[a.length][b.length];
  }
  function regDomain(host) {      // "login.paypal.com" -> "paypal.com"
    const p = host.toLowerCase().split('.');
    if (p.length <= 2) return host.toLowerCase();
    const last2 = p.slice(-2).join('.');
    return SLD.includes(last2) ? p.slice(-3).join('.') : last2;
  }
  const isIp = h => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.startsWith('[');
  function normalise(label) {     // undo common character swaps: paypa1 -> paypal
    return label.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's');
  }
  function hasBrand(label, name) {
    return name.length < 4 ? new RegExp('(^|-)' + name + '($|-)').test(label) : label.includes(name);
  }
  function parseUrl(raw) {
    const clean = raw.replace(/[.,;:!?)]+$/, '');
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(clean);
    try {
      const u = new URL(hasScheme ? clean : 'https://' + clean);
      return { raw: clean, hasScheme, u, host: u.hostname.toLowerCase() };
    } catch (e) { return null; }
  }
  function findUrls(text) {
    return [...new Set(text.match(/\b(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi) || [])];
  }
  function looksLikeUrl(t) { return /^(https?:\/\/)?[^\s\/]+\.[a-z]{2,}([\/:?#]|$)/i.test(t) || /^(https?:\/\/)?\d{1,3}(\.\d{1,3}){3}/.test(t); }
  function hdr(text, name) {
    const m = text.match(new RegExp('^' + name + ':[ \\t]*(.+)$', 'im'));
    return m ? m[1].trim() : '';
  }
  function addr(s) { const m = s.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i); return m ? m[0].toLowerCase() : ''; }
  function addFlag(ctx, id, detail) {
    const f = ctx.flags[id] || (ctx.flags[id] = { id, details: [] });
    if (detail && !f.details.includes(detail)) f.details.push(detail);
  }
  function isOfficial(reg, brand) { return BRANDS[brand].includes(reg); }

  /* ---------- URL checks ---------- */
  function checkUrl(ctx, raw) {
    const p = parseUrl(raw); if (!p) return;
    const { u, host } = p, reg = isIp(host) ? host : regDomain(host);
    ctx.domains.add(reg);
    ctx.urls.push({ url: p.raw, domain: reg });

    if (isIp(host)) addFlag(ctx, 'ipHost', host);
    if (u.username || u.password) addFlag(ctx, 'atSign', p.raw);
    if (host.includes('xn--')) addFlag(ctx, 'punycode', host);
    if (p.hasScheme && u.protocol === 'http:') addFlag(ctx, 'noHttps', p.raw);
    if (SHORTENERS.includes(reg)) addFlag(ctx, 'shortener', reg);
    if (!isIp(host) && BAD_TLDS.includes(host.split('.').pop())) addFlag(ctx, 'badTld', '.' + host.split('.').pop());
    if (!isIp(host) && host.split('.').length - reg.split('.').length >= 3) addFlag(ctx, 'manySub', host);
    if (p.raw.length > 100) addFlag(ctx, 'longUrl', p.raw.slice(0, 40) + '…');
    const words = URL_WORDS.filter(w => (host + u.pathname).toLowerCase().includes(w));
    if (words.length >= 2 || words.some(w => host.includes(w))) addFlag(ctx, 'urlWords', words.join(', '));

    if (!isIp(host)) {                       // look-alike / brand misuse
      const label = reg.split('.')[0], norm = normalise(label);
      for (const name of Object.keys(BRANDS)) {
        if (isOfficial(reg, name)) continue;
        if (norm === name && label !== name) addFlag(ctx, 'lookalike', `${reg} imitates ${name}`);
        else if (name.length >= 5 && label !== name && lev(label, name) <= 1) addFlag(ctx, 'lookalike', `${reg} looks like ${name}`);
        else if (hasBrand(norm, name) || (name.length >= 4 && host.replace(reg, '').includes(name)))
          addFlag(ctx, 'brandInUrl', `"${name}" appears in ${host}, but the real domain is ${reg}`);
      }
    }
  }

  /* ---------- text checks ---------- */
  function wordHits(text, list) { const t = text.toLowerCase(); return list.filter(w => t.includes(w)); }
  function credentialRequest(text) {      // only counts when the message ASKS for the item
    const t = text.toLowerCase(), hits = [];
    for (const w of CREDS) {
      const re = new RegExp('\\b' + w + '\\b', 'g'); let m;
      while ((m = re.exec(t))) {
        const before = t.slice(Math.max(0, m.index - 45), m.index), after = t.slice(m.index, m.index + w.length + 25);
        const asks = /\b(send|share|enter|provide|reply|confirm|verify|update|submit|give|type|tell|click)\b/.test(before + ' ' + after);
        const denies = /(do not|don't|dont|never|not)\s+(share|disclose|give|reveal|tell|send)[^.]{0,25}$/.test(before);
        if (asks && !denies) { hits.push(w); break; }
      }
    }
    return hits;
  }
  function checkText(ctx, text) {
    let h;
    if ((h = wordHits(text, URGENT)).length) addFlag(ctx, 'urgency', h.slice(0, 3).join(', '));
    if ((h = wordHits(text, THREAT)).length) addFlag(ctx, 'threat', h.slice(0, 3).join(', '));
    if ((h = credentialRequest(text)).length) addFlag(ctx, 'credentials', h.slice(0, 3).join(', '));
    if ((h = wordHits(text, REWARD)).length) addFlag(ctx, 'reward', h.slice(0, 3).join(', '));
    if (/\bpay\b[^\n]{0,45}\b(fee|fees|charge|customs|processing|tax)\b|\b(fee|fees|charge)\b[^\n]{0,30}\bpay\b/i.test(text)) addFlag(ctx, 'payment', 'asks for a fee');
    if (/\bdear (customer|user|sir|madam|account holder|member)\b/i.test(text)) addFlag(ctx, 'greeting', 'Dear Customer');
    const noUrls = text.replace(/\b(?:https?:\/\/|www\.)\S+/gi, ' ');
    const att = noUrls.match(/\b[\w\-]+\.(exe|scr|bat|vbs|js|zip|rar|iso|apk|html?|docm|xlsm)\b/gi);
    if (att) addFlag(ctx, 'attachment', [...new Set(att)].slice(0, 3).join(', '));
    const re = /<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi; let m;       // pasted HTML mail
    while ((m = re.exec(text))) {
      const shown = m[2].replace(/<[^>]+>/g, '').trim();
      if (looksLikeUrl(shown)) {
        const a = parseUrl(shown), b = parseUrl(m[1]);
        if (a && b && regDomain(a.host) !== regDomain(b.host)) addFlag(ctx, 'linkMismatch', `shows ${shown} but goes to ${b.host}`);
      }
    }
  }

  /* ---------- e-mail header checks ---------- */
  function checkHeaders(ctx, headers) {
    const from = hdr(headers, 'From'), reply = hdr(headers, 'Reply-To');
    const fromAddr = addr(from), replyAddr = addr(reply);
    if (!fromAddr) return;
    const fromReg = regDomain(fromAddr.split('@')[1]);
    ctx.info.sender = fromAddr;  ctx.domains.add(fromReg);
    if (replyAddr) ctx.info.replyTo = replyAddr;
    if (replyAddr && regDomain(replyAddr.split('@')[1]) !== fromReg) addFlag(ctx, 'replyTo', `${fromAddr} vs ${replyAddr}`);

    const display = from.replace(/<.*$/, '').replace(/["']/g, '').toLowerCase();
    for (const name of Object.keys(BRANDS))
      if (hasBrand(display.replace(/\s+/g, ''), name) && !isOfficial(fromReg, name)) addFlag(ctx, 'displayName', `name says "${name}", address is ${fromAddr}`);
    if (FREE_MAIL.includes(fromReg) && /\b(bank|support|security|helpdesk|service|team|winners?|official)\b/.test(display + ' ' + hdr(headers, 'Subject').toLowerCase()))
      addFlag(ctx, 'freeMail', fromAddr);
    for (const name of Object.keys(BRANDS)) {            // look-alike sender domain
      const label = fromReg.split('.')[0];
      if (!isOfficial(fromReg, name) && normalise(label) === name && label !== name) addFlag(ctx, 'lookalike', `sender domain ${fromReg} imitates ${name}`);
    }

    const spf = (headers.match(/\bspf=(\w+)/i) || headers.match(/^Received-SPF:\s*(\w+)/im) || [])[1];
    const dkim = (headers.match(/\bdkim=(\w+)/i) || [])[1];
    const dmarc = (headers.match(/\bdmarc=(\w+)/i) || [])[1];
    ctx.info.auth = { spf: spf || 'not found', dkim: dkim || 'not found', dmarc: dmarc || 'not found' };
    if (spf && /^(fail|softfail)$/i.test(spf)) addFlag(ctx, 'spf', 'spf=' + spf);
    if (dkim && /^fail$/i.test(dkim)) addFlag(ctx, 'dkim', 'dkim=' + dkim);
    if (dmarc && /^fail$/i.test(dmarc)) addFlag(ctx, 'dmarc', 'dmarc=' + dmarc);
    if (!spf && !dkim && !dmarc) ctx.notes.push('No SPF/DKIM/DMARC results were found in the pasted headers. Paste the full "Authentication-Results" header for a stronger check.');
    else if ([spf, dkim, dmarc].every(x => x && x.toLowerCase() === 'pass')) ctx.notes.push('SPF, DKIM and DMARC all passed, so the sender really owns this domain. (A scammer can still own a look-alike domain.)');
  }

  /* ---------- main entry ---------- */
  function analyze(mode, input) {
    const text = input.trim();
    const ctx = { flags: {}, notes: [], domains: new Set(), urls: [], info: {} };
    if (mode === 'link') {
      const tokens = text.split(/\s+/).filter(looksLikeUrl);
      if (!tokens.length) return { error: 'No link found. Paste a link such as https://example.com/page' };
      tokens.slice(0, 10).forEach(t => checkUrl(ctx, t));
    } else {
      const hasHeaders = /^(from|subject|reply-to|return-path|to):/im.test(text);
      const split = text.search(/\r?\n\s*\r?\n/);
      const headers = hasHeaders ? (split > -1 ? text.slice(0, split) : text) : '';
      const body = hasHeaders && split > -1 ? text.slice(split) : (hasHeaders ? '' : text);
      if (hasHeaders) checkHeaders(ctx, headers);
      else ctx.notes.push('No e-mail headers detected, so only the message text and links were checked.');
      checkText(ctx, hasHeaders ? headers.replace(/^(authentication-results|received-spf|dkim-signature):.*$/gim, '') + '\n' + body : body);
      const urls = findUrls(body);
      urls.slice(0, 10).forEach(u => checkUrl(ctx, u));
      if (!urls.length) ctx.notes.push('No links were found in the message.');
    }
    const flags = Object.values(ctx.flags).map(f => ({ ...f, ...RULES[f.id] })).sort((a, b) => b.weight - a.weight);
    const score = Math.min(100, flags.reduce((s, f) => s + f.weight, 0));
    const verdict = score >= 50 ? 'Phishing' : score >= 20 ? 'Suspicious' : 'Safe';
    return { mode, score, verdict, flags, notes: ctx.notes, info: { ...ctx.info, urls: ctx.urls, domains: [...ctx.domains] } };
  }

  return { analyze, RULES };
})();
