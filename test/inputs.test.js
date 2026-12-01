import assert from 'node:assert/strict';
import path from 'node:path';
import {writeFileSync} from 'node:fs';
import {describe, it} from 'node:test';
import SpamScanner from '../src/index.js';
import {scoreResults} from '../src/score.js';
import {readJsonl} from '../src/sources.js';
import {message, temporaryDirectory} from './helpers/index.js';

const offline = {phishing: {cloudflare: false}};

async function collect(iterable) {
	const out = [];
	for await (const item of iterable) {
		out.push(item);
	}

	return out;
}

describe('languages allowed by other codes', () => {
	it('allows Norwegian as "no" and Filipino as "fil"', async () => {
		const scanner = new SpamScanner({...offline, classifier: false});
		const norwegian = 'Hei Kari,\n\nTakk for møtet i går. Jeg har sendt deg referatet fra styremøtet, og vi må bestemme datoen for neste samling før fredag. Kan du se gjennom budsjettet og gi meg beskjed om det er noe som mangler? Vi snakkes i morgen.\n\nMed vennlig hilsen\nOla';
		const filipino = 'Magandang umaga po! Salamat sa inyong mensahe kahapon. Ipapadala ko po ang mga dokumento bukas ng hapon pagkatapos ng aming pulong sa opisina. Sana ay maayos ang lahat sa inyong pamilya.';
		for (const [text, allowed, detected] of [[norwegian, ['no'], 'nb'], [filipino, ['fil'], 'tl']]) {
			const result = await scanner.scan(`From: a@sender.example\r\nTo: b@recipient.example\r\nSubject: hei\r\n\r\n${text}\r\n`, {allowedLanguages: allowed});
			assert.equal(result.results.language.language, detected);
			assert.equal(result.results.language.notAllowed, false, allowed[0]);
		}
	});
});

describe('link hosts counted once', () => {
	it('counts a link through a security gateway, or with a final dot, by the host looked up', async () => {
		const scanner = new SpamScanner({...offline, classifier: false});
		const safe = url => `https://nam12.safelinks.protection.outlook.com/?url=${encodeURIComponent(url)}&amp;data=05`;
		for (const html of [
			`<a href="${safe('https://a.example.com/')}">A</a> <a href="${safe('https://b.example.org/')}">B</a>`,
			'<a href="https://www.example.com./x">x</a>',
			'<a href="https://[2001:db8::1]/x">x</a>',
		]) {
			const result = await scanner.scan(`From: a@sender.example\r\nTo: b@recipient.example\r\nSubject: hi\r\nContent-Type: text/html\r\n\r\n${html}\r\n`);
			assert.equal(result.results.uncheckedHosts, 0, html);
		}
	});
});

describe('the session and the authentication results a server already has', () => {
	const names = result => result.tests.map(test => test.name);

	it('marks extortion sent as its reader\'s own address, and mail from no top-level domain that another domain\'s server sent, as spam', async () => {
		const scanner = new SpamScanner({...offline, classifier: false});
		const failed = {
			spf: {status: {result: 'softfail'}}, dkim: {results: [{status: {result: 'none'}}]}, dmarc: {status: {result: 'none'}}, arc: {status: {result: 'none'}},
		};
		const session = {envelope: {mailFrom: {address: 'jane@example.net'}, rcptTo: [{address: 'jane@example.net'}]}};
		const own = fields => scanner.scan(message({from: 'jane@example.net', to: 'jane@example.net', ...fields}), {session, authenticationResults: failed});
		const extortion = await own({subject: 'Aviso importante', text: 'He entrado en su dispositivo. Transfiera 900 USD a mi monedero Litecoin: ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9'});
		assert.equal(extortion.isSpam, true);
		assert.deepEqual(names(extortion).sort(), ['OWN_ADDRESS_EXTORTION', 'SELF_SPOOF', 'SPF_SOFTFAIL']);
		// (a device's report to its owner, sent the same way, is not)
		const report = await own({subject: 'Backup report', text: 'Backup finished: 14 files, 0 errors.'});
		assert.equal(report.isSpam, false);
		assert.deepEqual(names(report).sort(), ['SELF_SPOOF', 'SPF_SOFTFAIL']);

		const sent = {
			spf: {status: {result: 'pass'}, domain: 'sender.example'}, dkim: {results: [{status: {result: 'fail'}, signingDomain: 'sender.example'}]}, dmarc: {status: {result: 'none'}}, arc: {status: {result: 'none'}},
		};
		const forged = address => scanner.scan(message({from: 'support@mail.acme.zzq', subject: 'Notice', text: 'Your account needs attention.'}), {session: {envelope: {mailFrom: {address}, rcptTo: [{address: 'bob@example.org'}]}}, authenticationResults: sent});
		const notice = await forged('x@sender.example');
		assert.equal(notice.isSpam, true);
		assert.deepEqual(names(notice).sort(), ['DKIM_FAIL', 'FROM_UNKNOWN_TLD']);
		assert.equal(notice.score, 5);
		// (a machine's bounce, which has no envelope sender, is not)
		const bounce = await forged('');
		assert.equal(bounce.isSpam, false);
		assert.deepEqual(names(bounce).sort(), ['DKIM_FAIL', 'SPF_PASS']);
	});

	it('does not take the classifier\'s word alone for mail whose DMARC check met a DNS error', async () => {
		const scanner = new SpamScanner({...offline, classifier: false});
		const unchecked = {
			spf: {status: {result: 'temperror'}}, dkim: {results: [{status: {result: 'none'}}]}, dmarc: {status: {result: 'temperror'}}, arc: {status: {result: 'none'}},
		};
		const {results} = await scanner.scan(message({from: 'app@sender.example', subject: 'Error report', text: 'An error occurred in the nightly job.'}), {authenticationResults: unchecked});
		assert.equal(results.authentication.dmarc.status.result, 'temperror');
		// (as sure as the classifier gets: 6.25 points for any other mail)
		const sure = scoreResults({...results, classification: {probability: 0.9995}});
		assert.deepEqual(sure.tests.map(test => [test.name, test.score]), [['BAYES_999', 4]]);
		assert.equal(sure.isSpam, false);
		// (nor for mail the check was made for, with nothing else found)
		const checked = scoreResults({...results, classification: {probability: 0.9995}, authentication: {...results.authentication, dmarc: {status: {result: 'none'}}}});
		assert.deepEqual(checked.tests.map(test => [test.name, test.score]), [['BAYES_999', 4.5]]);
		assert.equal(checked.isSpam, false);
	});
});

describe('text without a header', () => {
	it('scans text whose first line is not a header field as the message\'s text, as parse() and learn() read it', async () => {
		const scanner = new SpamScanner({...offline, classifier: false});
		for (const text of ['Hello there, how are you?\nSecond line', 'Dear user:\nyour account is ready']) {
			const result = await scanner.scan(text);
			assert.equal(result.mail.text, text);
			assert.equal(result.mail.text, (await scanner.parse(text)).mail.text);
		}

		const headed = await scanner.scan('Subject: hi\n\nbody');
		assert.deepEqual([headed.mail.subject, headed.mail.text], ['hi', 'body']);
	});
});

describe('JSON Lines fields that hold nothing', () => {
	it('takes the next name when a field is empty or not a label, and the content before an address', async () => {
		const file = path.join(temporaryDirectory(), 'fields.jsonl');
		writeFileSync(file, `${[
			JSON.stringify({text: 'win a prize', label_text: '', label: 1}),
			JSON.stringify({text: 'see you', label_text: 'unknown', label: 'ham'}),
			JSON.stringify({email: 'sender@example.com', content: 'the quarterly report', label: 'ham'}),
			JSON.stringify({text: '', body: 'free money', label: 'spam'}),
			JSON.stringify({email: 'only an address field', label: 'nothing'}),
		].join('\n')}\n`);
		assert.deepEqual(await collect(readJsonl(file)), [
			{text: 'win a prize', subject: '', label: 'spam'},
			{text: 'see you', subject: '', label: 'ham'},
			{text: 'the quarterly report', subject: '', label: 'ham'},
			{text: 'free money', subject: '', label: 'spam'},
		]);
	});
});
