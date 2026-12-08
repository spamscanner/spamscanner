import {Buffer} from 'node:buffer';
import {readFile} from 'node:fs/promises';
import {debuglog} from 'node:util';
import {inspectAttachments, sniff} from './attachments.js';
import {
	authenticate, calculateAuthScore, normalizeAuthOutput, summarizeAuth,
} from './auth.js';
import {scanBuffer} from './clamav.js';
import {Classifier} from './classifier.js';
import {DnsChecker, lookupName} from './dnsbl.js';
import {visibleText} from './html.js';
import {carriedLinkHosts} from './links.js';
import HomographDetector from './homograph.js';
import {
	buildSessionInfo, isArbitrary, isOwnHost,
} from './is-arbitrary.js';
import {normalizeLanguageCode} from './language.js';
import {LLMClassifier} from './llm.js';
import {loadDefaultModel, loadModel, saveModel} from './model.js';
import {
	expandAttachments, isAggregateReport, isAttachedMessage, isDeliveryReport, namedTextParts, parseWithin,
} from './parse.js';
import {
	ReputationChecker, asciiHostname, matchList, reputationValues, trustReputation, trustedReputationValues,
} from './reputation.js';
import {
	drawnQrCode, drawnQrImages, qrCodesOf, qrSources,
} from './qr.js';
import {SHARED_TRACKERS} from './providers.js';
import {scoreResults} from './score.js';
import {
	extractLinks, getFeatures, isDeceptiveLink, isMailbox, obfuscationOf, registrableDomain, scriptLinks, segmentWords, unwrapLink,
} from './tokenizer.js';
import {VERSION} from './version.js';

const debug = debuglog('spamscanner');

/**
 * A detection result with a readable message. Converting one to a string
 * gives its message, so `results.phishing.join(' ')` reads naturally.
 * @param {object} fields
 * @returns {object}
 */
function finding(fields) {
	Object.defineProperty(fields, 'toString', {
		value() {
			return this.message;
		},
		enumerable: false,
	});
	return fields;
}

async function withTimeout(promise, ms, fallback) {
	let timer;
	try {
		return await Promise.race([
			promise,
			new Promise(resolve => {
				timer = setTimeout(() => resolve(fallback), ms);
			}),
		]);
	} finally {
		clearTimeout(timer);
	}
}

async function toBuffer(source) {
	if (Buffer.isBuffer(source)) {
		return source;
	}

	if (typeof source === 'string') {
		return Buffer.from(source, 'utf8');
	}

	if (source instanceof Uint8Array) {
		return Buffer.from(source);
	}

	if (source && typeof source[Symbol.asyncIterator] === 'function') {
		const chunks = [];
		for await (const chunk of source) {
			chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
		}

		return Buffer.concat(chunks);
	}

	throw new TypeError('A message must be a Buffer, a string, a Uint8Array or a readable stream');
}

/**
 * Settings and their defaults. Every key can be passed to the constructor and
 * most can be overridden for one message in scan()'s options.
 */
export const DEFAULTS = {
	// Score at which a message is spam, and at which servers should reject it.
	threshold: 5,
	rejectThreshold: 15,
	// Points per test (see DEFAULT_SCORES in score.js).
	scores: {},
	// The classifier: a Classifier, a model object or file path, or false to
	// turn it off. The default is the model shipped with the package.
	classifier: undefined,
	classifierOptions: {},
	// Language codes accepted (ISO 639-1). Mail confidently detected in another
	// language gets LANGUAGE_NOT_ALLOWED. Empty: every language.
	allowedLanguages: [],
	phishing: {
		// Ask Cloudflare's malware (1.1.1.2) and family (1.1.1.3) resolvers about link hosts.
		cloudflare: true,
		adult: true,
		maxHosts: 25,
		// Also read the links of the whole message and of what it carries
		// (attached messages, HTML, SVG and XML files, text files, invitations
		// and contact cards, documents in iframes and data: URLs) when link
		// hosts are looked up, for at most five seconds: off by default, as it
		// reads all of it, up to 50 MB of attachments.
		attachments: false,
		// Milliseconds the link lookups may take in all (default: timeout).
		timeout: undefined,
		// Also look up host names written in the text without a link or a path
		// ("evil.example"), which mail clients make links of, as far as there is
		// room: off by default, as a quoted reply or a signature may name any
		// site (they are checked for lookalikes either way).
		hostsInText: false,
		// Characters of text read for links (twice as many of HTML): more than
		// for the classifier (maxLength), as a link anywhere in a message may be
		// followed; a longer message sets results.linksTruncated.
		maxLength: 1_000_000,
		// Options for the lookalike domain detector: brands, extraBrands, allowlist, strictMode.
		homograph: {},
		// Domains of established senders (each covers its subdomains), such as
		// the most visited sites: when one passes DMARC, a link that shows a
		// partner's address and goes to the sender's own domain is its click
		// tracking, not a disguise, and its own domain is not counted as a
		// malicious one. Not a provider of mailboxes, whose domain is anyone's.
		knownSenders: [],
		// Whether the sender signed in to send the message, as to a mail
		// server's submission port: its From address is then genuine for link
		// checks, as one that passes DMARC (outbound mail has no
		// authentication to check).
		authenticatedSender: false,
	},
	// DNS blocklists: { ip: ['zen.spamhaus.org'], domain: ['dbl.spamhaus.org'] }.
	dnsbl: {ip: [], domain: []},
	// Name servers for DNS checks (default: the system's) and their timeout.
	dns: {servers: null, timeout: 3000},
	attachments: true,
	// Read the QR codes of images, PDF files and those drawn in a message, for
	// their links (see qr.js).
	qrCodes: true,
	// A function that decodes an image the scanner does not itself (WebP,
	// progressive JPEG): async buffer => ({width, height, data, channels}),
	// or null.
	decodeImage: null,
	arbitrary: true,
	// SPF, DKIM, DMARC and ARC (needs the client IP: scan(raw, {session: {remoteAddress}})).
	authentication: false,
	// { allowlist, denylist, apiUrl, headers, timeout } or false.
	reputation: false,
	// ClamAV: true to use clamd's default socket, or { socket } or { host, port }.
	clamav: false,
	// A second opinion from a language model (see llm.js), or null.
	llm: null,
	// Optional models you load yourself (see the docs): { model, threshold }.
	// toxicity.model.classify([text]) returns @tensorflow-models/toxicity predictions;
	// nsfw.model.classify(imageBuffer) returns nsfwjs predictions.
	toxicity: false,
	nsfw: false,
	// Characters of body text read; longer bodies are cut.
	maxLength: 100_000,
	// Milliseconds allowed for each network check.
	timeout: 10_000,
	// SMTP session defaults (remoteAddress, resolvedClientHostname, helo, envelope).
	session: {},
};

// An object without its undefined values, so that an option passed as
// undefined keeps its default.
function defined(object) {
	return object && typeof object === 'object' ? Object.fromEntries(Object.entries(object).filter(([, value]) => value !== undefined)) : object;
}

// The nested settings merged key by key with their defaults.
const NESTED = ['phishing', 'dnsbl', 'dns', 'session'];

/**
 * @typedef {object} SmtpSession
 * @property {string} [remoteAddress] - the client's IP address
 * @property {string} [resolvedClientHostname] - its verified reverse DNS name
 * @property {string} [helo] - the name it gave in HELO or EHLO
 * @property {{mailFrom?: {address?: string}, rcptTo?: Array<{address?: string}>}} [envelope]
 */

/**
 * @typedef {object} ReputationOptions
 * @property {string[]} [allowlist] - IPs, domains and addresses always accepted
 * @property {string[]} [denylist] - IPs, domains and addresses always rejected
 * @property {string} [apiUrl] - reputation service URL
 * @property {Record<string, string>} [headers] - for the service, e.g. authorization
 * @property {number} [timeout]
 * @property {number} [concurrency] - parallel service requests
 * @property {number} [cacheTtl] - milliseconds answers are kept
 * @property {number} [cacheSize]
 */

/**
 * @typedef {import('./legacy.js').LegacyOptions} LegacyOptions
 */

/**
 * @typedef {ScannerSettings & LegacyOptions} SpamScannerOptions - the settings,
 *   and the options of earlier versions they are read from
 */

/**
 * @typedef {object} ScannerSettings
 * @property {number} [threshold] - score at which a message is spam (5)
 * @property {number} [rejectThreshold] - score at which servers reject it (15)
 * @property {Record<string, number>} [scores] - points per test (see DEFAULT_SCORES)
 * @property {Classifier|object|string|false} [classifier] - a classifier, a model object or file, or false
 * @property {object} [classifierOptions]
 * @property {string[]|null} [allowedLanguages] - ISO 639-1 codes; empty for every language
 * @property {{cloudflare?: boolean, adult?: boolean, maxHosts?: number, attachments?: boolean, hostsInText?: boolean, timeout?: number, maxLength?: number, homograph?: object}} [phishing]
 * @property {{ip?: string[], domain?: string[]}} [dnsbl] - DNS blocklist zones
 * @property {{servers?: string[]|null, timeout?: number, resolve4?: (name: string, servers?: string[]|null) => Promise<string[]>}} [dns]
 * @property {boolean} [attachments]
 * @property {boolean} [qrCodes] - read QR codes for their links (true)
 * @property {((image: Buffer) => Promise<{width: number, height: number, data: Uint8Array, channels: number}|null>)|null} [decodeImage] - decodes images the scanner does not (WebP, progressive JPEG)
 * @property {boolean} [macros] - flag macros, active PDFs and RTF objects
 * @property {boolean} [arbitrary]
 * @property {boolean|object} [authentication] - SPF, DKIM, DMARC and ARC (see authenticate())
 * @property {false|ReputationOptions} [reputation]
 * @property {string[]} [allowlist] - IPs and hostnames of clients, and authenticated sender domains and addresses, always accepted
 * @property {string[]} [denylist] - IPs, domains and addresses always rejected
 * @property {boolean|{socket?: string, host?: string, port?: number, timeout?: number}} [clamav] - timeout: milliseconds for all of a message's attachments (60000)
 * @property {object|null} [llm] - see LLMClassifier
 * @property {false|{model: {classify: Function}, threshold?: number}} [toxicity]
 * @property {false|{model: {classify: Function}, threshold?: number}} [nsfw]
 * @property {number} [maxLength] - characters of body text read (100000)
 * @property {number} [timeout] - milliseconds allowed for each network check (10000)
 * @property {SmtpSession} [session]
 */

/**
 * @typedef {SpamScannerOptions & {authenticationResults?: object}} ScanOptions
 */

/**
 * @typedef {object} ScanTest
 * @property {string} name
 * @property {number} score
 * @property {string} description
 */

/**
 * @typedef {object} ScanFinding - a detection; converts to its message
 * @property {string} type
 * @property {string} message
 * @property {boolean} [unlessAuthenticated] - not counted toward the score of a sender that passes DMARC
 * @property {boolean} [unlessSigned] - with `unlessAuthenticated`: only when a DKIM signature aligned with the From domain passes too
 * @property {boolean} [quoted] - a malicious link only in a message it carries, which takes no credit away (see scoreResults)
 */

/**
 * @typedef {object} ReputationAnswer - a reputation service's answer for one value
 * @property {boolean} isTruthSource
 * @property {string|null} truthSourceValue
 * @property {boolean} isAllowlisted
 * @property {string|null} allowlistValue
 * @property {boolean} isDenylisted
 * @property {string|null} denylistValue
 * @property {string} [error] - why the service could not be asked
 */

/**
 * @typedef {object} ReputationResult
 * @property {boolean} isTruthSource
 * @property {string|null} truthSourceValue
 * @property {boolean} isAllowlisted
 * @property {string|null} allowlistValue
 * @property {boolean} isDenylisted
 * @property {string|null} denylistValue
 * @property {string[]} checkedValues - the values looked up
 * @property {Record<string, ReputationAnswer>} details - the service's answer per value
 * @property {Record<string, string>} allowlisted - each value on the allowlist, with its entry
 */

/**
 * @typedef {object} ScanDetails
 * @property {{category: string, probability: number, spam: number, ham: number, clues: Array<{feature: string, probability: number}>, coverage?: {feature: string|null, spam: number, ham: number, confidence: number}}} classification - coverage: how well the training data covers the message's language (absent when the classifier is off)
 * @property {string|null} parseError - the MIME parser's limit (more than 1000 parts, or a part's header over 1 MB) the message or a message attached to it exceeds, so that it was not read whole, or why an attached message could not be read (MIME_TOO_COMPLEX), or null
 * @property {ScanFinding[]} phishing
 * @property {ScanFinding[]} attachments
 * @property {ScanFinding[]} viruses
 * @property {ScanFinding[]} arbitrary - rules that decide on their own
 * @property {{invisible: number, mixed: number, styled: boolean, qrCode: boolean}} obfuscation
 * @property {string[]} qrCodes - the texts of its QR codes, at most ten
 * @property {object|null} authentication - SPF, DKIM, DMARC and ARC results
 * @property {ReputationResult|null} reputation
 * @property {Array<{zone: string, value: string, answers: string[]}>} dnsbl
 * @property {{language: string|null, script: string|null, notAllowed: boolean}} language
 * @property {ScanFinding[]} toxicity
 * @property {ScanFinding[]} nsfw
 * @property {object|null} llm - the language model's verdict
 * @property {ScanFinding[]} executables
 * @property {ScanFinding[]} macros
 * @property {number} uncheckedHosts - link hosts beyond phishing.maxHosts, not looked up
 * @property {number} timedOutHosts - link hosts looked up but not answered
 * @property {Array<{filename: string, error: string}>} virusScanErrors - attachments clamd could not scan
 * @property {Array<{filename: string, reason: string}>} virusScanSkipped - attachments larger than clamd accepts (StreamMaxLength), not scanned
 * @property {Array<{filename: string, reason: string}>} unopenedAttachments - attached messages not opened, past the limits attached messages are read within (nested more than 3 deep, more than 100 attachments in them, or more than 25 MB of them), whose attachments were not inspected: not scored, as forwarded messages can be nested so
 * @property {boolean} linksTruncated - whether text beyond phishing.maxLength was not read for links
 * @property {boolean} linksTooComplex - whether a link host of the message or of what it carries was never read whole
 * @property {boolean} linksIncomplete - whether an attachment was left unread for links, for time
 * @property {{detected: boolean, domains: ScanFinding[], riskScore: number}} idnHomographAttack
 */

/**
 * @typedef {object} ScanResult
 * @property {boolean} isSpam
 * @property {number} score
 * @property {number} threshold
 * @property {number} rejectThreshold
 * @property {'accept'|'tag'|'reject'} action
 * @property {string} message
 * @property {ScanTest[]} tests
 * @property {ScanDetails} results
 * @property {string[]} links
 * @property {string|null} language
 * @property {string[]} tokens
 * @property {object} mail - the message parsed by mailparser
 * @property {Array<object>} attached - its attachments and those of its attached messages (see expandAttachments)
 * @property {string} version
 * @property {{totalTime: number}} metrics
 */

function mergeLegacyOptions(input) {
	const options = defined(input);
	for (const key of NESTED) {
		if (options[key] !== undefined) {
			options[key] = defined(options[key]);
		}
	}

	const config = {...options};
	// Options of earlier versions.
	if (options.enableAuthentication !== undefined && config.authentication === undefined) {
		// (without the client's details, which go to the session: there a
		//  scan's own session replaces them)
		const {ip, helo, sender, hostname, ...authOptions} = options.authOptions || {};
		config.authentication = options.enableAuthentication ? authOptions : false;
	}

	if (options.authOptions) {
		const {ip, helo, sender, hostname} = options.authOptions;
		config.session = {
			...(ip ? {remoteAddress: ip} : {}),
			...(helo ? {helo} : {}),
			...(hostname ? {resolvedClientHostname: hostname} : {}),
			...(sender ? {envelope: {mailFrom: {address: sender}, rcptTo: []}} : {}),
			...options.session,
		};
	}

	if (options.enableReputation && options.reputationOptions?.apiUrl && config.reputation === undefined) {
		config.reputation = {apiUrl: options.reputationOptions.apiUrl, timeout: options.reputationOptions.timeout};
	}

	if (options.enableMacroDetection === false || options.enableArbitraryDetection === false) {
		if (options.enableArbitraryDetection === false) {
			config.arbitrary = false;
		}

		if (options.enableMacroDetection === false) {
			config.macros = false;
		}
	}

	if (options.strictIDNDetection) {
		config.phishing = {...options.phishing, homograph: {...options.phishing?.homograph, strictMode: true}};
	}

	if (options.clamscan !== undefined && config.clamav === undefined) {
		const {clamscan} = options;
		// (the clamscan package's options: clamdscan {socket, host, port}, or
		//  the same at the top)
		const daemon = {...clamscan, ...clamscan?.clamdscan};
		config.clamav = typeof clamscan === 'object' && clamscan ? {socket: daemon.socket, host: daemon.host, port: daemon.port} : Boolean(clamscan);
	}

	if (options.allowlist || options.denylist) {
		config.reputation = {
			...(typeof config.reputation === 'object' ? config.reputation : {}), ...(options.allowlist ? {allowlist: options.allowlist} : {}), ...(options.denylist ? {denylist: options.denylist} : {}),
		};
	}

	return config;
}

// The most hosts of a message checked for lookalikes (links first).
const MAX_LOOKALIKE_HOSTS = 1000;
// At most this many deceptive links are reported for a message (one is enough
// to score it)
const MAX_DECEPTIVE_LINKS = 50;
// The links of a result of checkLinks whose text shows another address than
// they go to, for scan() to read again by what the message's authentication
// shows (see deceptiveLinks)
const DECEPTIVE_CANDIDATES = new WeakMap();

function deceptiveFinding(link, unlessAuthenticated) {
	return finding({
		type: 'deceptive_link',
		url: link.url,
		text: link.text,
		unlessAuthenticated,
		message: `A link shows "${link.text}" but goes to ${link.host}`,
	});
}

// Whether a message is a report in a standard form, whose own words the
// classifier does not read (see scan)
const isReport = mail => isDeliveryReport(mail) || isAggregateReport(mail);

/**
 * The registrable domains that authenticated a message: of each DKIM
 * signature that passes for the whole body (one of only its start, `l=`,
 * signs nothing added after it, links included), and of the envelope sender
 * (or the HELO name) SPF passes for.
 * @param {object|null} authentication
 * @returns {string[]}
 */
function senderDomains(authentication) {
	const domains = [];
	for (const entry of Array.isArray(authentication?.dkim?.results) ? authentication.dkim.results : []) {
		if (entry?.status?.result === 'pass' && !(entry.status.underSized > 0)) {
			domains.push(asciiHostname(entry.signingDomain));
		}
	}

	if (authentication?.spf?.status?.result === 'pass') {
		domains.push(asciiHostname(authentication.spf.domain));
	}

	return [...new Set(domains.filter(Boolean).map(domain => registrableDomain(domain)).filter(Boolean))];
}

/**
 * The obfuscation of a message (see obfuscationOf): of the text its HTML
 * shows and of its plain text, the more of each (the HTML part always
 * counts, and an alternative part, the same text again, is not counted
 * twice), and whether it draws a QR code without an image (see
 * drawnQrCode); and the text its HTML shows.
 * @param {object} mail - parsed message
 * @param {object} message
 * @param {string} message.html
 * @param {string} message.text
 * @param {number} message.maxLength
 * @returns {{obfuscation: {invisible: number, mixed: number, styled: boolean, qrCode: boolean}, shownText: string}}
 */
function obfuscationOfMessage(mail, {html, text, maxLength}) {
	const subject = mail.subject || '';
	const plain = obfuscationOf(`${subject}\n${text}`, {maxLength});
	const shownText = visibleText(html.slice(0, maxLength * 2)).text;
	const shown = obfuscationOf(`${subject}\n${shownText}`, {maxLength});
	return {
		obfuscation: {
			invisible: Math.max(plain.invisible, shown.invisible),
			mixed: Math.max(plain.mixed, shown.mixed),
			styled: plain.styled || shown.styled,
			qrCode: drawnQrCode(html.slice(0, maxLength * 2), [text, shownText], {maxLength}),
		},
		shownText,
	};
}

// Whether a message's From address is genuine: by a DMARC pass (that earns
// DMARC_PASS, of a message read whole), a passing DKIM signature of the From
// domain where it has no DMARC record, a trusted forwarder's ARC seal, or
// its sender having signed in to send it (see phishing.authenticatedSender)
function isGenuine(authentication, {readWhole, signedIn}) {
	return signedIn || (readWhole && Boolean(authentication) && (
		authentication.score.tests.some(test => test.name === 'DMARC_PASS')
		|| (authentication.dmarc?.status?.result === 'none' && Boolean(authentication.dkim?.aligned))
		|| authentication.arc?.trusted === true));
}

// Milliseconds the QR codes of a message are read for at most
const QR_TIME = 1000;

/**
 * The QR codes of a message (see qrCodesOf), unless `qrCodes: false`, and
 * the links they hold (`qr: true`), at most ten.
 * @param {object} message
 * @param {object[]} message.attached - its attachments, opened
 * @param {string} message.html
 * @param {string[]} message.texts - its text, and the text its HTML shows
 * @param {boolean} message.drawn - whether it draws a QR code without an
 *   image (see drawnQrCode)
 * @param {object} config
 * @returns {Promise<{codes: string[], links: object[]}>}
 */
async function readQrLinks({
	attached, html, texts, drawn,
}, config) {
	if (config.qrCodes === false) {
		return {codes: [], links: []};
	}

	// (the images of the whole HTML, which is read once for them, and the
	//  QR codes drawn in as much of it as the classifier reads)
	const codes = await qrCodesOf({...qrSources(attached, html), drawn: drawn ? drawnQrImages(html.slice(0, config.maxLength * 2), texts, {maxLength: config.maxLength}) : []}, {
		decode: config.decodeImage,
		deadline: Date.now() + Math.min(QR_TIME, Math.max(100, config.timeout / 2)),
	});
	const links = [...new Map(codes.flatMap(code => extractLinks(code, '', {maxLength: 4096})).map(link => [link.url, {...link, text: null, qr: true}])).values()].slice(0, 10);
	return {codes, links};
}

/**
 * The findings of a message's QR codes and script links: a QR code that holds
 * a link, from a sender whose From address is not shown genuine (see
 * isGenuine: a shop's QR code to its app, or a shortener, is no sign of
 * phishing, and the link of every QR code is checked as the message's
 * others are, whoever sends it); and a link that runs a script or opens a
 * page held in the link (see scriptLinks), from any sender. One of each at
 * most.
 * @param {object} message
 * @param {object[]} message.qrLinks
 * @param {string} message.html
 * @param {object|null} message.authentication
 * @param {boolean} message.readWhole
 * @param {boolean} message.signedIn
 * @returns {object[]}
 */
function qrAndScriptFindings({
	qrLinks, html, authentication, readWhole, signedIn,
}) {
	const findings = [];
	if (qrLinks.length > 0 && !isGenuine(authentication, {readWhole, signedIn})) {
		findings.push({
			type: 'qr_code_link', host: qrLinks[0].host, url: qrLinks[0].url, message: `A QR code in the message goes to ${qrLinks[0].host}`,
		});
	}

	const [script] = scriptLinks(html);
	if (script) {
		findings.push({
			type: 'script_link', href: script.href, message: `A link${script.text ? ` showing "${script.text}"` : ''} runs a script or opens a page held in it (${script.href})`,
		});
	}

	return findings;
}

/**
 * The deceptive links of a message that count (see isDeceptiveLink), by what
 * its authentication shows: who sent it (the domains of `senderDomains`), and
 * whether its From address is genuine, which a DMARC pass (that earns
 * DMARC_PASS, of a message read whole) shows, or a passing DKIM signature of
 * the From domain where the domain has no DMARC record (`dkim.aligned`), or
 * a trusted forwarder's ARC seal (`arc.trusted`), or its sender having
 * signed in to send it (`signedIn`, see phishing.authenticatedSender).
 * @param {object[]} links - see DECEPTIVE_CANDIDATES
 * @param {object} message
 * @param {string} message.from
 * @param {object|null} message.authentication
 * @param {boolean} message.readWhole
 * @param {boolean} message.known
 * @param {string[]} message.recipients
 * @param {boolean} message.signedIn
 * @returns {object[]}
 */
function deceptiveLinks(links, {
	from, authentication, readWhole, known, recipients, signedIn,
}) {
	const authenticated = isGenuine(authentication, {readWhole, signedIn});
	const options = {
		from, authenticated, known, senders: senderDomains(authentication), recipients,
	};
	return links.filter(link => isDeceptiveLink(link, options)).slice(0, MAX_DECEPTIVE_LINKS).map(link => deceptiveFinding(link, false));
}

// Attachments sent to clamd at the same time, and milliseconds for all of a
// message's attachments (clamav.timeout).
const CLAMAV_CONCURRENCY = 4;
const CLAMAV_TIMEOUT = 60_000;
// The reply of clamd for a file larger than it accepts (StreamMaxLength),
// which it gives on every try, as clamav-milter skips a file over its
// MaxFileSize. Others, its scan limits too (MaxScanSize, MaxFiles,
// MaxRecursion, MaxScanTime, which an archive bomb reaches), are failures.
const CLAMAV_LIMITS = /size limit exceeded/i;
// Images classified by the NSFW model, at most.
const MAX_NSFW_IMAGES = 10;

// Reputation services whose answers a scanner keeps (the most recently used).
const MAX_REPUTATION_CACHES = 100;

/**
 * A reputation checker sharing the scanner's answers from the same service
 * (URL and headers). The size of the shared cache is the one it was made
 * with, so a cacheSize given for one message does not shrink it.
 * @param {SpamScanner} scanner
 * @param {object} settings - ReputationChecker options
 * @returns {ReputationChecker}
 */
function sharedReputationChecker(scanner, settings) {
	const key = JSON.stringify([settings.apiUrl, settings.headers]);
	const shared = scanner.reputationCaches.get(key) || {cache: new Map(), cacheSize: settings.cacheSize};
	// (most recently used last; the least recently used goes first)
	scanner.reputationCaches.delete(key);
	scanner.reputationCaches.set(key, shared);
	if (scanner.reputationCaches.size > MAX_REPUTATION_CACHES) {
		scanner.reputationCaches.delete(scanner.reputationCaches.keys().next().value);
	}

	return new ReputationChecker({...settings, cache: shared.cache, cacheSize: shared.cacheSize});
}

// The domain of a message's (first) From address, or "" for none.
function fromDomain(mail) {
	const address = mail.from?.value?.[0]?.address;
	const at = typeof address === 'string' ? address.lastIndexOf('@') : -1;
	return at === -1 ? '' : address.slice(at + 1).toLowerCase();
}

// Whether a sender's domain is one of the known senders (see
// phishing.knownSenders): under one of the domains, and not a provider of
// mailboxes, whose domain is anyone's.
function isKnownSender(domain, knownSenders) {
	if (typeof domain !== 'string' || !Array.isArray(knownSenders) || knownSenders.length === 0) {
		return false;
	}

	const list = new Set(knownSenders.filter(entry => typeof entry === 'string' && !entry.includes('@')).map(entry => entry.trim().toLowerCase().replace(/\.$/, '')));
	return Boolean(matchList(domain, list, {hostnamesOnly: true})) && !isMailbox(domain);
}

// A message to parse from raw input: text whose first line is not a header
// field ("Name: value", or an mbox "From " line) as the body of a message
// with no header, so its text is the input, as parse(), learn() and scan()
// all read it.
function withHeader(raw) {
	const first = raw.subarray(0, 1000).toString('latin1');
	const headerless = raw.length > 0 && !/^(?:[!-9;-~]+[ \t]*:|From |[\r\n])/.test(first);
	return headerless ? Buffer.concat([Buffer.from('\r\n'), raw]) : raw;
}

/**
 * Spam Scanner: scores a message for spam, phishing, scams and malware.
 *
 * @example
 * const scanner = new SpamScanner();
 * const result = await scanner.scan(rawMessage, {session: {remoteAddress: '192.0.2.1'}});
 * if (result.isSpam) console.log(result.score, result.tests);
 */
export class SpamScanner {
	/**
	 * @param {SpamScannerOptions} [options] - see DEFAULTS
	 */
	constructor(options = {}) {
		const merged = mergeLegacyOptions(options);
		this.config = {
			...DEFAULTS,
			...merged,
			phishing: {...DEFAULTS.phishing, ...merged.phishing},
			dnsbl: {...DEFAULTS.dnsbl, ...merged.dnsbl},
			dns: {...DEFAULTS.dns, ...merged.dns},
		};
		this.classifier = null;
		// (a model file or object is read now, so a missing or damaged model
		//  stops the scanner from starting rather than failing every scan)
		if (typeof this.config.classifier === 'string' || (this.config.classifier && typeof this.config.classifier === 'object')) {
			this.getClassifier();
		}

		this.homograph = new HomographDetector(this.config.phishing.homograph);
		this.dns = new DnsChecker({servers: this.config.dns.servers, timeout: this.config.dns.timeout, resolve4: this.config.dns.resolve4});
		// (the answers of each reputation service, failures too, kept for every
		//  checker of it: lists given for one message keep what is known)
		this.reputationCaches = new Map();
		this.reputation = this.config.reputation ? sharedReputationChecker(this, this.config.reputation) : null;
		this.llm = this.config.llm ? new LLMClassifier(this.config.llm) : null;
		this.llms = new WeakMap();
		this.metrics = {totalScans: 0, averageTime: 0, lastScanTime: 0};
		for (const name of ['toxicity', 'nsfw']) {
			const setting = this.config[name];
			if (setting && typeof setting.model?.classify !== 'function') {
				throw new TypeError(`The ${name} check needs { model } with a classify() method; see https://spamscanner.net/docs/api/#${name}`);
			}
		}
	}

	/**
	 * The classifier, loaded on first use.
	 * @returns {Classifier|null}
	 */
	getClassifier() {
		if (this.classifier || this.config.classifier === false) {
			return this.classifier;
		}

		const setting = this.config.classifier;
		if (setting instanceof Classifier) {
			this.classifier = setting;
		} else if (typeof setting === 'string') {
			this.classifier = loadModel(setting, this.config.classifierOptions);
		} else if (setting && typeof setting === 'object') {
			this.classifier = Classifier.fromJSON(setting, this.config.classifierOptions);
		} else {
			this.classifier = loadDefaultModel(this.config.classifierOptions);
		}

		return this.classifier;
	}

	/**
	 * Parse a raw message with mailparser, as scan() does: a message beyond
	 * the parser's limits (more than 1000 MIME parts, a part's header over
	 * 1 MB) is read for what can be read of it. Text whose first line is not
	 * a header field ("Name: value", or an mbox "From " line) is read as the
	 * body of a message with no header, so its text is the input; other
	 * input mailparser cannot read gives a message with no text. Other errors
	 * are thrown. `error` is the parser's limit the message exceeds, so that
	 * only its first parts were read (as scan() reports it, see parseError),
	 * or null.
	 * @param {Buffer|string|Uint8Array|AsyncIterable} source
	 * @returns {Promise<{raw: Buffer, mail: object, error: string|null}>}
	 */
	async parse(source) {
		const raw = await toBuffer(source);
		const {mail, error} = await parseWithin(withHeader(raw));
		return {raw, mail, error: error ?? null};
	}

	/**
	 * Classifier features of a parsed message.
	 * @param {object} mail
	 * @returns {ReturnType<typeof getFeatures>}
	 */
	getFeatures(mail) {
		return getFeatures(mail, {maxLength: this.config.maxLength});
	}

	/**
	 * Words of a text in any language, normalized (see segmentWords). Useful
	 * for search indexes.
	 * @param {string} text
	 * @param {string} [locale]
	 * @returns {string[]}
	 */
	getTokens(text, locale) {
		return segmentWords(text, {locale, maxLength: this.config.maxLength}).words;
	}

	/**
	 * Parse a message and return its words and parsed form, as earlier
	 * versions did.
	 * @param {Buffer|string} source
	 * @returns {Promise<{tokens: string[], features: string[], mail: object}>}
	 */
	async getTokensAndMailFromSource(source) {
		const {mail} = await this.parse(source);
		const {words, features} = this.getFeatures(mail);
		return {tokens: words, features, mail};
	}

	/**
	 * Classify features with the classifier.
	 * @param {string[]} features
	 * @returns {object} probability, category (spam, ham, unsure or disabled) and the strongest clues
	 */
	getClassification(features) {
		const classifier = this.getClassifier();
		if (!classifier) {
			return {
				category: 'disabled', probability: 0.5, spam: 0.5, ham: 0.5, clues: [],
			};
		}

		return classifier.classify(features);
	}

	/**
	 * Teach the classifier one message.
	 * @param {Buffer|string} source
	 * @param {'spam'|'ham'} category
	 * @returns {Promise<void>}
	 */
	async learn(source, category) {
		const {mail} = await this.parse(source);
		if (!this.getClassifier()) {
			// The classifier was turned off: learning starts a new one.
			this.classifier = new Classifier(this.config.classifierOptions);
		}

		this.classifier.learn(this.getFeatures(mail).features, category);
	}

	/**
	 * Undo learn() for a message.
	 * @param {Buffer|string} source
	 * @param {'spam'|'ham'} category
	 * @returns {Promise<void>}
	 */
	async unlearn(source, category) {
		const {mail} = await this.parse(source);
		const classifier = this.getClassifier();
		if (classifier) {
			classifier.unlearn(this.getFeatures(mail).features, category);
		}
	}

	/**
	 * Save the classifier, with everything it learned, to a file.
	 * @param {string} file
	 * @param {object} [options] - see Classifier#toJSON
	 */
	saveModel(file, options) {
		const classifier = this.getClassifier() || new Classifier(this.config.classifierOptions);
		saveModel(classifier, file, options);
	}

	/**
	 * Scan a message file.
	 * @param {string} file
	 * @param {ScanOptions} [options] - as for scan()
	 * @returns {Promise<ScanResult>}
	 */
	async scanFile(file, options) {
		return this.scan(await readFile(file), options);
	}

	// (`from`: the sender's domain; `carried`: the link hosts of the whole
	//  message and of what it carries, see carriedLinkHosts; `quoted`: the
	//  link hosts of the messages attached to it, a malicious one of which
	//  that is not one of its own is `quoted`, see scoreResults;
	//  `recipients`: the registrable domains of its recipients, see
	//  isDeceptiveLink)
	async checkLinks(links, config, hosts = [], options = {}) {
		const {
			from = '', carried = null, quoted = [], recipients,
		} = typeof options === 'string' ? {from: options} : (options ?? {});
		const known = isKnownSender(from, config.phishing?.knownSenders);
		const phishing = [];
		const homographs = [];
		const seenHosts = new Set();
		const analysed = new Set();
		const lookalike = (host, extra) => {
			// (at most MAX_LOOKALIKE_HOSTS hosts a message: each takes up to
			// about a millisecond)
			if (analysed.has(host) || analysed.size >= MAX_LOOKALIKE_HOSTS) {
				return;
			}

			analysed.add(host);
			const analysis = this.homograph.detectHomographAttack(host);
			// (a host only named in the text counts when it is plainly an
			// imitation of a brand of five letters or more: a reply or a
			// signature may name any site, a brand's other domains, or a
			// company whose short name reads like a brand with a digit for a
			// letter, such as "lrs.com" for irs)
			const counts = extra.source === 'text'
				? analysis.riskScore >= 0.95 || (analysis.riskScore >= 0.85 && analysis.brand.length >= 5)
				: analysis.riskScore >= 0.5;
			if (counts) {
				const item = finding({
					type: 'homograph',
					...extra,
					domain: analysis.domain,
					unicode: analysis.unicode,
					brand: analysis.brand,
					riskScore: analysis.riskScore,
					riskFactors: analysis.riskFactors,
					mixedScripts: analysis.riskFactors.some(factor => factor.includes(' mixes ')),
					// (a brand names itself in its own other domains, and a sender
					//  links to the brands it sells or works with: only what scores
					//  BRAND_IN_DOMAIN, not an imitation of a brand's name)
					unlessAuthenticated: typeof from === 'string' && analysis.riskScore >= 0.6 && analysis.riskScore < 0.85
						&& !analysis.riskFactors.some(factor => factor.includes(' mixes ')),
					message: analysis.riskFactors.at(-1),
				});
				phishing.push(item);
				homographs.push(item);
			}
		};

		// (a link through a security gateway, Safe Links or Proofpoint, by the
		//  address it goes on to,
		//  written as link hosts are: without a final dot or IPv6 brackets)
		const destination = link => unwrapLink(link.url)?.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[(.*)]$/, '$1') || link.host;
		// (every one, for scan() to keep those that count by what the message's
		//  authentication shows: see deceptiveLinks)
		const deceptive = [];
		for (const link of links) {
			// (a link through click tracking counts by who sent it: see isDeceptiveLink)
			if (isDeceptiveLink(link, {from, recipients})) {
				if (deceptive.length < MAX_DECEPTIVE_LINKS) {
					phishing.push(deceptiveFinding(link, typeof from === 'string' && !isDeceptiveLink(link, {
						from, authenticated: true, known, recipients,
					})));
				}

				deceptive.push(link);
			}

			// (by the name looked up: a gateway's own host is not, and an
			//  address is none, see lookupName)
			const name = lookupName(destination(link));
			if (name) {
				seenHosts.add(name);
			}
		}

		// (links before hosts in the text, and links that show an address
		// first: a message cannot put a link out of reach with text, or the
		// hosts it shows with other links)
		// (a host found without a link, see extractLinks's bareHosts, counts as
		//  a host in the text does)
		const found = links.filter(link => !link.bare);
		const bare = links.filter(link => link.bare);
		for (const link of [...found.filter(link => link.text), ...found.filter(link => !link.text)]) {
			lookalike(destination(link), {url: link.url});
		}

		for (const link of bare) {
			lookalike(link.host, {source: 'text'});
		}

		// Host names in the text that are not links (written without
		// "http://", or in an email address) are checked for lookalikes only:
		// a quoted reply or a signature may name any site, so they are not
		// looked up.
		for (const host of hosts) {
			lookalike(host, {source: 'text'});
		}

		// The hosts looked up, in the order of the lookalike pass, the first
		// host of each registrable domain before the others: a message cannot
		// put a link out of reach with links to other hosts of one domain.
		// (by the names they are looked up as, see lookupName: "evil.example"
		//  for "x!y.evil.example" and "evil.example...")
		// (hosts found without a link last: they cannot put a link out of reach)
		// (and then those of the whole message and of what it carries, see
		//  carriedLinkHosts)
		const carriedHosts = (carried?.hosts ?? []).map(host => lookupName(host)).filter(Boolean);
		for (const host of carriedHosts) {
			seenHosts.add(host);
		}

		// (the first host of each domain of both first, the message's own
		//  before those of what it carries, then the rest of its own, then the
		//  rest of what it carries: neither can put the other's domains out of
		//  reach with hosts of one domain)
		const own = [...found.filter(link => link.text), ...found.filter(link => !link.text), ...bare].map(link => lookupName(destination(link))).filter(Boolean);
		const firsts = new Map();
		for (const host of [...own, ...carriedHosts]) {
			const domain = registrableDomain(host);
			if (!firsts.has(domain)) {
				firsts.set(domain, host);
			}
		}

		// (not the site of the recipients' own domain, in mail to them: a
		//  shop's customers reply with its links, and what a filter finds of
		//  that site is its owner's to act on; only when every recipient is at
		//  it, so mail to several domains cannot pass a link off as one's own;
		//  and not in mail its sender signed in to send, see
		//  phishing.authenticatedSender)
		const site = config.phishing.authenticatedSender !== true && recipients?.[0] && recipients.every(domain => domain === recipients[0]) ? recipients[0] : null;
		const skipped = host => site && registrableDomain(host) === site;
		for (const host of seenHosts) {
			if (skipped(host)) {
				seenHosts.delete(host);
			}
		}

		const checked = [...new Set([...firsts.values(), ...own, ...carriedHosts])].filter(host => !skipped(host)).slice(0, config.phishing.maxHosts);
		// (a host only in a message it carries, not one of its own)
		const ownHosts = new Set(own);
		const quotedHosts = new Set(quoted.map(host => lookupName(host)).filter(host => host && !ownHosts.has(host)));
		const domains = [...new Set(checked.map(host => registrableDomain(host)))];
		// Each host is looked up on its own, and what was found by the time
		// limit is kept (a slow answer for one host does not lose the others);
		// the hosts without an answer by then (or whose lookup failed) are
		// counted.
		const blocked = [];
		let answered = 0;
		const linkTimeout = Number(config.phishing.timeout) > 0 ? Number(config.phishing.timeout) : config.timeout;
		const cloudflare = async () => {
			await withTimeout(Promise.all(checked.map(async host => {
				const found = await this.dns.checkCloudflare([host], {adult: config.phishing.adult});
				blocked.push(...found);
				if (!found.unanswered?.length) {
					answered++;
				}
			})), linkTimeout, null);
			// (copies taken at once: an answer that comes later is not added
			//  after the fact)
			return {found: [...blocked], unanswered: checked.length - answered};
		};

		const [cloudflareResult, listed] = await Promise.all([
			config.phishing.cloudflare && checked.length > 0 ? cloudflare() : {found: [], unanswered: 0},
			config.dnsbl.domain?.length > 0 && domains.length > 0 ? withTimeout(this.dns.checkDomains(domains, config.dnsbl.domain), linkTimeout, []) : [],
		]);
		const tracked = host => SHARED_TRACKERS.has(host);
		for (const {host, category} of cloudflareResult.found) {
			phishing.push(finding(category === 'malware'
				? {
					type: 'malicious_domain',
					domain: host,
					// (not of a known sender that passes DMARC: in the mail of one
					//  of the most visited sites a domain the filter blocks is its
					//  own click tracking, "clicks.exchange.example". Another
					//  domain, a partner's or a page one of its alerts reports,
					//  only when the sender signed the message itself: a site's
					//  service that sends what its users write passes DMARC by
					//  SPF alone.
					//  Nor a mailing service's click tracking host that all of its
					//  customers share, in mail of any sender that passes DMARC: a
					//  block on it is for another customer's link)
					unlessAuthenticated: known || tracked(host),
					...(known && !tracked(host) && registrableDomain(host) !== registrableDomain(from) ? {unlessSigned: true} : {}),
					...(quotedHosts.has(host) ? {quoted: true} : {}),
					message: `Link hostname ${host} is blocked by Cloudflare's malware filtering as phishing or malware`,
				}
				: {type: 'adult_domain', domain: host, message: `Link hostname ${host} was detected by Cloudflare's family filtering to contain adult-related content`}));
		}

		for (const {zone, value} of listed) {
			phishing.push(finding({
				type: 'uribl', domain: value, zone, message: `Link domain ${value} is listed in ${zone}`,
			}));
		}

		const result = {
			phishing,
			homographs,
			// (at least one when the message has more hosts than were read)
			uncheckedHosts: Math.max(seenHosts.size - checked.length, carried?.more ? 1 : 0),
			timedOutHosts: cloudflareResult.unanswered,
		};
		DECEPTIVE_CANDIDATES.set(result, deceptive);
		return result;
	}

	/**
	 * Scan attachments with clamd, a few at a time, all within clamav.timeout
	 * (60 seconds). A connection refused or a busy clamd (EAGAIN) is tried
	 * once more.
	 * @param {Array<object>} attachments
	 * @param {object} config
	 * @returns {Promise<{viruses: object[], errors: Array<{filename: string, error: string}>, skipped: Array<{filename: string, reason: string}>}>}
	 */
	async scanViruses(attachments, config) {
		const settings = config.clamav === true ? {} : config.clamav;
		// (ClamAV has its own time limit for all of a message's attachments,
		//  not the network checks': a slow clamd would otherwise defer the
		//  message on every try)
		const budget = settings.timeout ?? CLAMAV_TIMEOUT;
		const deadline = Date.now() + budget;
		// (set when a scan runs out of the time left: a timer may fire a little
		//  before Date.now() reaches the deadline, as timers count from the
		//  time the event loop last read, and no scan starts after one has)
		let expired = false;
		const viruses = [];
		const errors = [];
		const skipped = [];
		const carriers = new Map();
		const queue = [...attachments];
		const scan = async (attachment, retry) => {
			try {
				return await scanBuffer(attachment.content, {...settings, timeout: Math.max(1, deadline - Date.now())});
			} catch (error) {
				if (retry && ['EAGAIN', 'ECONNREFUSED'].includes(error.code) && deadline > Date.now()) {
					return scan(attachment, false);
				}

				throw error;
			}
		};

		const worker = async () => {
			while (queue.length > 0) {
				const attachment = queue.shift();
				const filename = attachment.filename || 'unnamed attachment';
				if (expired || deadline <= Date.now()) {
					errors.push({filename, error: `not scanned within ${budget} ms`});
					continue;
				}

				try {
					// eslint-disable-next-line no-await-in-loop
					const result = await scan(attachment, true);
					if (result.infected) {
						const found = finding({
							type: 'virus', filename, virus: result.viruses, message: `Attachment "${filename}" contains ${result.viruses.join(', ')}`,
						});
						viruses.push(found);
						// (an attached message: its attachments are named after it,
						//  as expandAttachments names them)
						if (isAttachedMessage(attachment)) {
							carriers.set(found, attachment.filename || 'attached message');
						}
					}
				} catch (error) {
					debug('virus scan failed: %s', error.message);
					expired ||= Boolean(error.timedOut);
					// (an attachment larger than clamd accepts is not scanned, as
					//  clamav-milter skips one over its MaxFileSize: the same on
					//  every try, it is not a failure to try again)
					if (CLAMAV_LIMITS.test(error.message)) {
						skipped.push({filename, reason: error.message.replace(/^clamd: (?:stream: )?/, '')});
					} else {
						errors.push({filename, error: error.message});
					}
				}
			}
		};

		await Promise.all(Array.from({length: Math.min(CLAMAV_CONCURRENCY, attachments.length)}, () => worker()));
		// (clamd finds a virus in an attached message, which it reads, and
		//  again in the attachment of it that carries the virus: only that one
		//  is reported)
		const reported = viruses.filter(item => {
			const prefix = carriers.get(item);
			if (prefix === undefined) {
				return true;
			}

			const inner = new Set(viruses.filter(other => other.filename.startsWith(`${prefix}/`)).flatMap(other => other.virus));
			return !item.virus.every(name => inner.has(name));
		});
		return {viruses: reported, errors, skipped};
	}

	async scanToxicity(mail, config, shown = mail.text) {
		const {model, threshold = 0.7} = config.toxicity;
		const text = [mail.subject, shown].filter(Boolean).join('\n').slice(0, 5000);
		if (text.trim().length < 10) {
			return [];
		}

		try {
			const predictions = await withTimeout(Promise.resolve(model.classify([text])), config.timeout, []);
			return predictions
				.map(prediction => ({label: prediction.label, probability: prediction.results?.[0]?.probabilities?.[1] ?? 0}))
				.filter(prediction => prediction.probability >= threshold)
				.map(prediction => finding({
					type: 'toxicity', category: prediction.label, probability: prediction.probability, message: `Toxic content: ${prediction.label} (${(prediction.probability * 100).toFixed(1)}%)`,
				}));
		} catch (error) {
			debug('toxicity check failed: %s', error.message);
			return [];
		}
	}

	async scanNsfw(attachments, config) {
		const {model, threshold = 0.6} = config.nsfw;
		// (the first images only, all within one time limit)
		const images = attachments.filter(attachment => ['png', 'jpg', 'gif', 'webp'].includes(sniff(attachment.content)?.type)).slice(0, MAX_NSFW_IMAGES);
		const deadline = Date.now() + config.timeout;
		const results = [];
		for (const image of images) {
			const left = deadline - Date.now();
			if (left <= 0) {
				break;
			}

			try {
				// eslint-disable-next-line no-await-in-loop
				const predictions = await withTimeout(Promise.resolve(model.classify(image.content)), left, []);
				const hit = predictions.find(prediction => ['Porn', 'Hentai', 'Sexy'].includes(prediction.className) && prediction.probability >= threshold);
				if (hit) {
					results.push(finding({
						type: 'nsfw', filename: image.filename || 'unnamed image', category: hit.className, probability: hit.probability, message: `Image "${image.filename || 'unnamed image'}" looks like ${hit.className.toLowerCase()} content (${(hit.probability * 100).toFixed(1)}%)`,
					}));
				}
			} catch (error) {
				debug('NSFW check failed: %s', error.message);
			}
		}

		return results;
	}

	/**
	 * Scan a message.
	 *
	 * @param {Buffer|string|Uint8Array|AsyncIterable} source - the raw message
	 * @param {ScanOptions} [options] - settings for this message only (see DEFAULTS), plus:
	 * @param {object} [options.session] - what the receiving server knows:
	 *   remoteAddress (client IP), resolvedClientHostname (verified reverse
	 *   DNS), helo, and envelope { mailFrom: {address}, rcptTo: [{address}] }
	 * @param {object} [options.authenticationResults] - SPF, DKIM, DMARC and
	 *   ARC results the receiving server already has, as mailauth's
	 *   authenticate() gives them ({spf, dkim: {results}, dmarc, arc}): scored
	 *   as if checked here, without checking again (a forwarder's ARC seal is
	 *   believed as `authentication.trustedArcSealers` says)
	 * @returns {Promise<ScanResult>} isSpam, score, threshold, action
	 *   ("accept", "tag" or "reject"), message, tests, results (per detector),
	 *   links, language, tokens, mail and metrics
	 */
	async scan(source, options = {}) {
		const started = Date.now();
		const extra = mergeLegacyOptions(options);
		const config = {
			...this.config,
			...extra,
			phishing: {...this.config.phishing, ...extra.phishing},
			dnsbl: {...this.config.dnsbl, ...extra.dnsbl},
			session: {...this.config.session, ...extra.session},
		};
		const {session} = config;
		// (lists or a service given for this message: a checker for it, with
		//  the scanner's settings for what is not given)
		const reputationChecker = Object.hasOwn(extra, 'reputation')
			? (extra.reputation ? sharedReputationChecker(this, {...this.config.reputation, ...extra.reputation}) : null)
			: this.reputation;
		const raw = await toBuffer(source);
		// (a message beyond the parser's limits is read for its first parts,
		//  and gets MIME_TOO_COMPLEX)
		const parsed = await parseWithin(withHeader(raw));
		const {mail} = parsed;
		const parseErrors = parsed.error ? [parsed.error] : [];
		const extracted = getFeatures(mail, {maxLength: config.maxLength});
		// (the links checked: those of the whole message, up to
		//  phishing.maxLength, not only of what the classifier reads)
		const linkLength = Number.isFinite(config.phishing.maxLength) && config.phishing.maxLength > 0 ? config.phishing.maxLength : 1_000_000;
		const text = typeof mail.text === 'string' ? mail.text : '';
		const html = typeof mail.html === 'string' ? mail.html : '';
		const checkedLinks = extractLinks(text.slice(0, linkLength), html.slice(0, linkLength * 2), {maxLength: linkLength * 2, bareHosts: true});
		const linksTruncated = text.length > linkLength || html.length > linkLength * 2;

		// Obfuscation seen by the tokenizer (see obfuscationOfMessage).
		const {obfuscation, shownText} = obfuscationOfMessage(mail, {html, text, maxLength: config.maxLength});

		// (with the attachments of attached messages, and those not opened;
		//  text parts named as files, and the other names attachments give in
		//  their Content-Type, are inspected by name)
		const unopened = [];
		const opened = [];
		const named = [];
		const attached = await expandAttachments(mail.attachments, parseErrors, undefined, {unopened, mails: opened, named});
		// A delivery status notification is its mail server's own words, the
		// same for any message it returns, and the classifier knows them from
		// the bounces of spam: it reads the message returned (the first one
		// attached) in their place, and has no say when none is. Everything
		// else is checked as in any message. (Not one whose own text links
		// anywhere, which a mail server's does not: it is read as any message,
		// so the type is no way around the classifier for a message that asks
		// to follow a link.) Nor has it a say on a DMARC aggregate report
		// without links: one is the same few words and a file of counts for
		// every domain, which receivers that do not set their own domain up
		// send too, and their words alone marked those as spam beside the
		// failure.
		const classification = this.getClassification(isReport(mail) && extracted.links.length === 0
			? (opened[0] ? getFeatures(opened[0], {maxLength: config.maxLength}).features : [])
			: extracted.features);
		// (every link host of the message and of what it carries, when link
		//  hosts are looked up: see carriedLinkHosts)
		const carried = config.phishing.attachments === true && (config.phishing.cloudflare || config.dnsbl.domain?.length > 0)
			? carriedLinkHosts(mail, {
				mails: opened, attachments: attached, maxHosts: config.phishing.maxHosts, hostsInText: config.phishing.hostsInText === true,
			})
			: null;
		// (and those of the messages attached to it, see checkLinks's `quoted`)
		const quoted = carried && opened.length > 0
			? carriedLinkHosts(opened[0], {mails: opened.slice(1), maxHosts: config.phishing.maxHosts, hostsInText: config.phishing.hostsInText === true}).hosts
			: [];
		const attachments = config.attachments === false ? [] : inspectAttachments([...attached, ...namedTextParts(mail), ...named]).filter(item => config.macros !== false || !['macro', 'pdf_active', 'rtf_object'].includes(item.type)).map(item => finding(item));
		// (the links of its QR codes, checked as its other links are, and
		//  looked up before them)
		const qr = await readQrLinks({
			attached, html, texts: [text, shownText], drawn: obfuscation.qrCode,
		}, config);
		checkedLinks.unshift(...qr.links);

		// (the registrable domains of the recipients, see isDeceptiveLink)
		const recipients = (Array.isArray(session.envelope?.rcptTo) ? session.envelope.rcptTo : []).map(rcpt => asciiHostname(typeof rcpt?.address === 'string' ? rcpt.address.slice(rcpt.address.lastIndexOf('@') + 1) : null)).filter(Boolean).map(domain => registrableDomain(domain));
		const [links, authentication, checkedReputation, dnsbl, virusScan, toxicity, nsfw] = await Promise.all([
			this.checkLinks(checkedLinks, config, extracted.hosts, {
				from: fromDomain(mail), carried, quoted, recipients,
			}),
			config.authenticationResults && typeof config.authenticationResults === 'object'
				// (with the forwarders whose ARC seal is believed, as when the
				//  message is checked here)
				? normalizeAuthOutput(config.authenticationResults, {trustedArcSealers: config.authentication?.trustedArcSealers})
				: (config.authentication && session.remoteAddress
					// (the client is always the scan's: settings never name it)
					? withTimeout(authenticate(raw, {
						timeout: config.timeout, ...(typeof config.authentication === 'object' ? config.authentication : {}), ip: session.remoteAddress, helo: session.helo, sender: session.envelope?.mailFrom?.address,
					}), config.timeout, null)
					: null),
			reputationChecker ? withTimeout(reputationChecker.check(reputationValues(mail, session)), config.timeout, null) : null,
			session.remoteAddress && config.dnsbl.ip?.length > 0 ? withTimeout(this.dns.checkIp(session.remoteAddress, config.dnsbl.ip), config.timeout, []) : [],
			// (clamd reads a message it cannot be given in parts whole)
			config.clamav ? this.scanViruses(parsed.error ? [{filename: 'message.eml', contentType: 'message/rfc822', content: raw}] : attached, config) : {viruses: [], errors: [], skipped: []},
			// (the text a mail client shows, of the HTML too)
			config.toxicity ? this.scanToxicity(mail, config, extracted.text) : [],
			config.nsfw ? this.scanNsfw(attached, config) : [],
		]);
		const {viruses} = virusScan;
		// (only what cannot be forged allowlists a message: the client, and
		//  sender addresses that authentication shows are genuine)
		const reputation = checkedReputation && trustReputation(checkedReputation, trustedReputationValues(mail, session, authentication));

		if (authentication) {
			// (never as a caller says: by the client's verified name)
			authentication.ownHost = isOwnHost(buildSessionInfo(mail, session), authentication);
			authentication.score = calculateAuthScore(authentication, typeof config.authentication === 'object' ? config.authentication.weights : undefined);
		}

		// (the deceptive links that count by what the message's authentication
		//  shows, in place of those checkLinks found without it)
		const phishing = [
			...deceptiveLinks(DECEPTIVE_CANDIDATES.get(links), {
				from: fromDomain(mail),
				authentication,
				readWhole: parseErrors.length === 0,
				known: isKnownSender(fromDomain(mail), config.phishing?.knownSenders),
				recipients,
				signedIn: config.phishing?.authenticatedSender === true,
			}),
			...links.phishing.filter(item => item.type !== 'deceptive_link'),
			...qrAndScriptFindings({
				qrLinks: qr.links,
				html: html.slice(0, linkLength * 2),
				authentication,
				readWhole: parseErrors.length === 0,
				signedIn: config.phishing?.authenticatedSender === true,
			}),
		];
		const arbitrary = config.arbitrary === false ? {rules: [], score: 0, reasons: []} : isArbitrary(mail, {session, authentication, known: isKnownSender(fromDomain(mail), config.phishing?.knownSenders)});
		// ("en-US" and "eng" are English too)
		const allowed = (config.allowedLanguages || []).map(code => normalizeLanguageCode(code)).filter(Boolean);
		const language = {
			language: extracted.language,
			script: extracted.script,
			notAllowed: Boolean(allowed.length > 0 && extracted.language && !allowed.includes(extracted.language)),
		};

		const results = {
			// Limits of the MIME parser the message or a message attached to it
			// exceeds, or why an attached message could not be read (it was not
			// read whole), or null.
			parseError: parseErrors.length > 0 ? [...new Set(parseErrors)].join('; ') : null,
			classification,
			phishing,
			attachments,
			viruses,
			arbitrary,
			obfuscation,
			// The texts of its QR codes, at most ten (see qrCodesOf).
			qrCodes: qr.codes,
			authentication,
			reputation,
			dnsbl,
			language,
			toxicity,
			nsfw,
			llm: null,
		};
		const scoring = {scores: config.scores, threshold: config.threshold, rejectThreshold: config.rejectThreshold};
		let scored = scoreResults(results, scoring);

		// Ask the language model when the decision is close or the classifier unsure.
		// (`llm: false` or `null` for a scan asks no model; other settings than
		//  the scanner's get their own client, kept for the next scan with them)
		let {llm} = this;
		if (config.llm === false || config.llm === null) {
			llm = null;
		} else if (config.llm && config.llm !== this.config.llm) {
			if (!this.llms.has(config.llm)) {
				this.llms.set(config.llm, new LLMClassifier(config.llm));
			}

			llm = this.llms.get(config.llm);
		}

		if (llm) {
			const settings = config.llm;
			const mode = String(settings.mode || 'auto').toLowerCase();
			const low = settings.minScore ?? config.threshold - 4;
			const high = settings.maxScore ?? config.rejectThreshold;
			const close = scored.score >= low && scored.score < high;
			if (mode === 'always' || (mode === 'auto' && (close || classification.category === 'unsure' || classification.category === 'disabled'))) {
				try {
					results.llm = await llm.classify(mail, {
						links: extracted.links, text: extracted.text, hidden: extracted.hidden, authentication: authentication ? summarizeAuth(authentication) : null,
					});
				} catch (error) {
					debug('LLM check failed: %s', error.message);
					results.llm = {
						verdict: null, error: error.message, provider: llm.config.provider, model: llm.config.model,
					};
				}

				scored = scoreResults(results, scoring);
			}
		}

		const reasons = scored.tests.filter(test => test.score > 0).sort((a, b) => b.score - a.score).map(test => test.name);
		const time = Date.now() - started;
		this.metrics.totalScans++;
		this.metrics.lastScanTime = time;
		this.metrics.averageTime += (time - this.metrics.averageTime) / this.metrics.totalScans;

		return {
			isSpam: scored.isSpam,
			score: scored.score,
			threshold: scored.threshold,
			rejectThreshold: scored.rejectThreshold,
			action: scored.action,
			message: scored.isSpam ? `Spam (${reasons.slice(0, 5).join(', ')})` : 'Ham',
			tests: scored.tests,
			results: {
				...results,
				// Rules that decide on their own (GTUBE, sextortion, PayPal invoice spam,
				// Microsoft's verdict); the others count only toward the score.
				arbitrary: arbitrary.rules.filter(rule => rule.score >= config.threshold).map(rule => finding({type: 'arbitrary', ...rule})),
				// Grouped as in earlier versions.
				executables: attachments.filter(item => ['executable', 'disguised_executable', 'double_extension', 'rtl_override', 'executable_in_archive', 'script_in_archive'].includes(item.type)),
				macros: attachments.filter(item => ['macro', 'pdf_active', 'rtf_object'].includes(item.type)),
				// Link hosts beyond phishing.maxHosts, which were not looked up.
				uncheckedHosts: links.uncheckedHosts,
				// Link hosts looked up but not answered: no answer within the time
				// limit, or the lookup failed.
				timedOutHosts: links.timedOutHosts,
				// Attachments clamd could not scan (it was unreachable, busy, or
				// refused the file, or the time limit was reached), as
				// {filename, error}: a message with any may hold a virus.
				virusScanErrors: virusScan.errors,
				// Attachments larger than clamd accepts (StreamMaxLength), not
				// scanned, as {filename, reason}: the same on every try, so not a
				// failure.
				virusScanSkipped: virusScan.skipped,
				// Attached messages not opened, past the limits attached messages
				// are read within (nested more than three deep, more than 100
				// attachments in them, or more than 25 MB of them), as
				// {filename, reason}: their attachments were not inspected. Not
				// scored (forwarded messages can be nested so), for a caller that
				// needs a message read whole, e.g. to block what it carries.
				unopenedAttachments: unopened,
				// Whether the message has more text than phishing.maxLength, whose
				// links were not read.
				linksTruncated,
				// Whether a link host of the message or of what it carries was
				// never read whole (it runs past where long text is cut to be
				// read, it goes through more security gateways than are
				// unwrapped, or it is in more documents than are read), and whether
				// an attachment was left unread for time: in either case not every
				// link was checked (see phishing.attachments).
				linksTooComplex: Boolean(carried?.tooComplex),
				linksIncomplete: Boolean(carried?.incomplete),
				idnHomographAttack: {
					detected: links.homographs.length > 0,
					domains: links.homographs,
					riskScore: Math.max(0, ...links.homographs.map(item => item.riskScore)),
				},
			},
			// (the links of the message, not hosts found without one)
			links: checkedLinks.filter(link => !link.bare).map(link => link.url),
			language: extracted.language,
			tokens: extracted.words,
			mail,
			// (the attachments of the message and of its attached messages, as
			//  read, an attached message's named after it)
			attached,
			version: VERSION,
			metrics: {totalTime: time},
		};
	}
}

export default SpamScanner;
export {Classifier} from './classifier.js';
export {getFeatures, segmentWords, unwrapLink} from './tokenizer.js';
export {detectLanguage} from './language.js';
export {LLMClassifier, PROVIDERS} from './llm.js';
export {DEFAULT_SCORES, scoreResults} from './score.js';
export {spamHeaders, rewriteMessage} from './headers.js';
export {
	loadModel, saveModel, defaultModelPath, loadDefaultModel,
} from './model.js';
export {train, evaluate, readExamples} from './train.js';
export {MilterServer} from './milter.js';
export {createHttpServer, createTcpServer} from './server.js';
export {createSpamdServer} from './spamd.js';
export {RECOMMENDED_MODELS, CLASSIFIER_MODELS, DECISION_MODELS} from './models.js';
export {VERSION} from './version.js';
