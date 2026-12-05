/* data.js - default tips, quiz questions and demo samples.
   All brands and messages below are INVENTED (as stated in the synopsis). */

const DEFAULT_TIPS = [
  { id: 't1',  cat: 'email', text: 'Check the sender address, not just the display name. "Bharat Union Bank" can be written by anyone; the address behind it cannot be faked as easily.' },
  { id: 't2',  cat: 'email', text: 'Hover over every link before clicking. If the real address differs from the text shown, do not click.' },
  { id: 't3',  cat: 'email', text: 'Be careful with urgency and threats such as "account blocked in 2 hours". Attackers want you to act before you think.' },
  { id: 't4',  cat: 'email', text: 'Genuine companies never ask for your password, OTP, PIN or CVV by e-mail.' },
  { id: 't5',  cat: 'email', text: 'Generic greetings like "Dear Customer" and unexpected attachments (.zip, .exe, .html) are warning signs.' },
  { id: 't6',  cat: 'email', text: 'Look at the e-mail headers. SPF, DKIM or DMARC showing "fail" means the sender may be spoofed.' },
  { id: 't7',  cat: 'sms',   text: 'Banks and payment apps do not send KYC-update or "account blocked" links by SMS. Open the official app yourself instead.' },
  { id: 't8',  cat: 'sms',   text: 'Be careful with shortened links (bit.ly, tinyurl). You cannot see where they lead.' },
  { id: 't9',  cat: 'sms',   text: 'Unexpected "parcel held", "refund" or "prize" messages that ask for a small fee are a common trick.' },
  { id: 't10', cat: 'sms',   text: 'Never share an OTP with anyone, even a person who claims to be from the bank or support team.' },
  { id: 't11', cat: 'website', text: 'Read the domain carefully. Look-alikes such as paypa1.com (number 1 instead of letter l) are common.' },
  { id: 't12', cat: 'website', text: 'The real domain is the part just before the first single "/". In "navipay.com.secure-login.top" the real domain is secure-login.top.' },
  { id: 't13', cat: 'website', text: 'A padlock (HTTPS) only means the connection is encrypted. Phishing sites can have it too.' },
  { id: 't14', cat: 'website', text: 'Type the address of your bank yourself or use a saved bookmark instead of following links from messages.' },
  { id: 't15', cat: 'after', text: 'If you clicked a suspicious link, do not enter anything. Close the page and run a malware scan.' },
  { id: 't16', cat: 'after', text: 'If you shared a password, change it at once and enable two-step verification. If money is involved, call your bank and report on cybercrime.gov.in or helpline 1930 (India).' }
];

const DEFAULT_QUIZ = [
  { id: 'q1', channel: 'SMS', answer: 'phishing',
    text: 'BUB ALERT: Your account will be BLOCKED today. Update your KYC now: http://bub-kyc-update.xyz/login',
    why: 'Urgent threat, a KYC link by SMS, and the link goes to bub-kyc-update.xyz, which is not the bank\'s own domain.' },
  { id: 'q2', channel: 'E-mail', answer: 'genuine',
    text: 'From: receipts@navipay.example\nSubject: Your NaviPay receipt\n\nYou paid Rs. 499 to Daily Mart on 12 Nov. No action is needed. You can see this payment in the NaviPay app. We never ask for your PIN or OTP by e-mail.',
    why: 'No link, no urgency, no request for information, and it tells you not to share secrets. It is only a receipt.' },
  { id: 'q3', channel: 'E-mail', answer: 'phishing',
    text: 'From: KartKing Winners <winner@gmail.com>\nSubject: Congratulations!!!\n\nDear Customer, you have WON Rs. 25,00,000 in our lucky draw. Pay a processing fee of Rs. 2,500 to claim your prize today.',
    why: 'A prize you never entered for, a fee to claim it, a generic greeting, and a company sending from a free Gmail address.' },
  { id: 'q4', channel: 'E-mail', answer: 'genuine',
    text: 'From: hr@medha-univ.example\nSubject: Leave policy reminder\n\nHi Neeraj, the updated leave policy is on the staff intranet you already use. There is no new login. Please read it before Friday.',
    why: 'It points to a place you already use, asks for no password and uses no threats. Always confirm in person if you are unsure.' },
  { id: 'q5', channel: 'SMS', answer: 'phishing',
    text: 'NaviPay: Unusual login detected. Verify your identity here: https://navipay.secure-login.top',
    why: 'The real domain is secure-login.top. "navipay" is only a name placed in front to fool you.' },
  { id: 'q6', channel: 'SMS', answer: 'phishing',
    text: 'ZippoCourier: Your parcel is on hold. Pay a Rs. 30 customs fee here: http://bit.ly/3xYz',
    why: 'A shortened link hides the destination, and asking for a small fee is a common way to steal card details.' },
  { id: 'q7', channel: 'SMS', answer: 'genuine',
    text: '482913 is your OTP for login to BUB NetBanking. Do not share it with anyone. - BUB',
    why: 'It contains no link and warns you not to share the OTP. You asked for it by trying to log in.' },
  { id: 'q8', channel: 'E-mail', answer: 'phishing',
    text: 'From: BUB Support <bub.support.team@gmail.com>\nSubject: Password expires in 2 hours\n\nDear user, reply to this mail with your current password and OTP to keep your account active.',
    why: 'A bank will never ask for your password or OTP, the sender is a free e-mail address, and it uses a short deadline.' }
];

const SAMPLES = {
  linkPhish: 'http://paypa1-secure-login.xyz/verify?account=1',
  linkSafe: 'https://en.wikipedia.org/wiki/Phishing',
  emailPhish:
`From: "PayPal Security" <service@paypa1-support.xyz>
Reply-To: helpdesk.recovery@gmail.com
Subject: URGENT: Your account will be suspended within 24 hours
Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=paypa1-support.xyz; dkim=none; dmarc=fail header.from=paypa1-support.xyz

Dear Customer,

We detected unusual activity. Your account will be suspended unless you verify now.
Confirm your password and OTP here: http://185.220.101.7/paypal/login

Failure to respond will lead to permanent closure.
Open the attached file Verify_Account.html to continue.`,
  emailSafe:
`From: Neeraj Kumar <neeraj@medha-univ.example>
Subject: Project meeting on Friday
Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass

Hi team,

Our A6 project meeting is on Friday at 11 am in Lab 3.
Please bring your latest report. The agenda is on the shared drive we always use.

Thanks,
Neeraj`
};
