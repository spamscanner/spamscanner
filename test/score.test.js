import assert from 'node:assert/strict';
import {Buffer} from 'node:buffer';
import {describe, it} from 'node:test';
import {
	foldHeader, rewriteMessage, spamHeaders, splitMessage,
} from '../src/headers.js';
import {DEFAULT_SCORES, bayesTestName, scoreResults} from '../src/score.js';

const names = result => result.tests.map(test => test.name);

describe('scoreResults', () => {
	it('scores the classifier on a sliding scale, named like SpamAssassin', () => {
		assert.deepEqual(scoreResults({classification: {probability: 1, category: 'spam'}}).tests, [{name: 'BAYES_999', score: DEFAULT_SCORES.bayesSpam, description: 'Classifier spam probability 100.0%'}]);
		assert.equal(scoreResults({classification: {probability: 0}}).score, -DEFAULT_SCORES.bayesHam);
		assert.deepEqual(names(scoreResults({classification: {probability: 0.5}})), ['BAYES_50']);
		assert.equal(scoreResults({classification: {probability: 0.5}}).tests[0].score, 0);
		// On the log-odds scale, 99% is exactly the spam threshold and 90% is not near it.
		assert.equal(scoreResults({classification: {probability: 0.99}}).score, 5);
		assert.equal(scoreResults({classification: {probability: 0.9}}).score, 2.39);
		assert.equal(scoreResults({classification: {probability: 0.01}}).score, -2);
		assert.deepEqual(names(scoreResults({classification: {probability: 0.7, category: 'disabled'}})), []);
		assert.deepEqual(names(scoreResults({classification: {}})), []);
		assert.deepEqual([0.9995, 0.995, 0.96, 0.85, 0.65, 0.45, 0.3, 0.1, 0.03, 0].map(p => bayesTestName(p)), ['BAYES_999', 'BAYES_99', 'BAYES_95', 'BAYES_80', 'BAYES_60', 'BAYES_50', 'BAYES_40', 'BAYES_20', 'BAYES_05', 'BAYES_00']);
	});

	it('scores links', () => {
		const result = scoreResults({
			phishing: [
				{type: 'homograph', riskScore: 0.95, message: 'a'},
				{
					type: 'homograph', riskScore: 0.6, mixedScripts: true, message: 'b',
				},
				{type: 'homograph', riskScore: 0.6, message: 'c'},
				{type: 'homograph', riskScore: 0.5, message: 'd'},
				{type: 'deceptive_link', message: 'e'},
				{type: 'malicious_domain', message: 'f'},
				{type: 'adult_domain', message: 'g'},
				{type: 'uribl', zone: 'dbl.spamhaus.org', message: 'h'},
				{type: 'something_new', message: 'i'},
			],
		});
		assert.deepEqual(names(result), ['PHISHING_LOOKALIKE_DOMAIN', 'MIXED_SCRIPT_DOMAIN', 'BRAND_IN_DOMAIN', 'TYPO_DOMAIN', 'DECEPTIVE_LINK', 'MALICIOUS_DOMAIN', 'ADULT_DOMAIN', 'URIBL_DBL']);
	});

	it('scores attachments, viruses, rules, obfuscation, authentication, reputation, blocklists and language', () => {
		const result = scoreResults({
			attachments: [{type: 'executable', message: 'x'}, {type: 'html_attachment', active: true, message: 'y'}, {type: 'macro', message: 'z'}, {type: 'unknown_kind'}],
			viruses: [{message: 'Eicar'}],
			arbitrary: {rules: [{name: 'GTUBE', score: 1000, message: 'gtube'}]},
			obfuscation: {
				invisible: 3, mixed: 2, styled: true, qrCode: true,
			},
			authentication: {score: {tests: [{name: 'DMARC_FAIL', score: 3.5}]}},
			reputation: {isDenylisted: true, denylistValue: 'bad.example'},
			dnsbl: [{zone: 'zen.spamhaus.org', value: '192.0.2.1'}],
			language: {notAllowed: true, language: 'ru'},
			toxicity: [{message: 'insult'}],
			nsfw: [{message: 'image'}],
		});
		assert.deepEqual(names(result), ['EXECUTABLE_ATTACHMENT', 'HTML_ATTACHMENT', 'MACRO_ATTACHMENT', 'VIRUS', 'GTUBE', 'INVISIBLE_CHARACTERS', 'MIXED_SCRIPT_WORDS', 'STYLED_LETTERS', 'DRAWN_QR_CODE', 'DMARC_FAIL', 'DENYLISTED', 'RBL_ZEN', 'LANGUAGE_NOT_ALLOWED', 'TOXIC_CONTENT', 'NSFW_IMAGE']);
		// (from a sender that passes neither SPF nor DKIM)
		assert.equal(result.tests[1].score, DEFAULT_SCORES.unauthenticatedHtmlAttachment);
		assert.equal(result.action, 'reject');
	});

	it('scores an HTML file with scripts or forms higher from a sender that passes neither SPF nor DKIM', () => {
		const html = (authentication, active = true, options = undefined) => scoreResults({attachments: [{type: 'html_attachment', message: 'x', active}], authentication}, options).tests.filter(test => test.name === 'HTML_ATTACHMENT').map(test => [test.name, test.score]);
		const none = {spf: {status: {result: 'permerror'}}, dmarc: {status: {result: 'none'}}, score: {tests: []}};
		assert.deepEqual(html(none), [['HTML_ATTACHMENT', DEFAULT_SCORES.unauthenticatedHtmlAttachment]]);
		assert.ok(DEFAULT_SCORES.unauthenticatedHtmlAttachment >= 5);
		// (a pass for any domain, as a mailing service's or a forwarder's)
		assert.deepEqual(html({spf: {status: {result: 'pass'}}, score: {tests: []}}), [['HTML_ATTACHMENT', DEFAULT_SCORES.activeHtmlAttachment]]);
		assert.deepEqual(html({dkim: {status: {result: 'pass'}}, score: {tests: []}}), [['HTML_ATTACHMENT', DEFAULT_SCORES.activeHtmlAttachment]]);
		assert.deepEqual(html({score: {tests: [{name: 'DKIM_PASS', score: -0.5}]}}), [['HTML_ATTACHMENT', DEFAULT_SCORES.activeHtmlAttachment]]);
		// (nor where no receiving server checked, nor for a file without them)
		assert.deepEqual(html(undefined), [['HTML_ATTACHMENT', DEFAULT_SCORES.activeHtmlAttachment]]);
		assert.deepEqual(html(none, false), [['HTML_ATTACHMENT', DEFAULT_SCORES.htmlAttachment]]);
		assert.deepEqual(html(none, undefined, {scores: {unauthenticatedHtmlAttachment: 3}}), [['HTML_ATTACHMENT', 3]]);
	});

	it('scores a script developers send as it is for less than a program', () => {
		const attachment = extra => scoreResults({attachments: [{type: 'executable', message: 'x', ...extra}]}).tests.map(test => [test.name, test.score]);
		assert.deepEqual(attachment({script: true}), [['EXECUTABLE_ATTACHMENT', DEFAULT_SCORES.scriptAttachment]]);
		assert.deepEqual(attachment({}), [['EXECUTABLE_ATTACHMENT', DEFAULT_SCORES.executable]]);
		assert.ok(DEFAULT_SCORES.scriptAttachment < 5 && DEFAULT_SCORES.executable >= 5);
		assert.deepEqual(scoreResults({attachments: [{type: 'executable', message: 'x', script: true}]}, {scores: {scriptAttachment: 0}}).tests, []);
	});

	it('takes points off for allowlisted and truth-source senders', () => {
		assert.deepEqual(names(scoreResults({reputation: {isAllowlisted: true, allowlistValue: 'x'}})), ['ALLOWLISTED']);
		assert.deepEqual(names(scoreResults({reputation: {isTruthSource: true, truthSourceValue: 'x'}})), ['TRUTH_SOURCE']);
		assert.deepEqual(names(scoreResults({reputation: {}})), []);
		assert.deepEqual(names(scoreResults({obfuscation: {invisible: 2, mixed: 1}})), []);
		// (from a sender that passes DMARC, only what does not hide a sender; in
		//  a message read whole, and by a pass that earns DMARC_PASS)
		const disguised = {
			phishing: [{type: 'deceptive_link', unlessAuthenticated: true, message: 'a'}, {type: 'homograph', riskScore: 0.6, message: 'b'}],
			obfuscation: {invisible: 3, mixed: 2, styled: true},
		};
		const passed = {score: {tests: [{name: 'DMARC_PASS', score: -1.5}]}};
		assert.deepEqual(names(scoreResults({...disguised, authentication: passed})), ['BRAND_IN_DOMAIN', 'DMARC_PASS']);
		assert.deepEqual(names(scoreResults({authentication: passed})), ['DMARC_PASS']);
		// (but a QR code drawn without an image, which no one but phishing draws)
		assert.deepEqual(names(scoreResults({obfuscation: {...disguised.obfuscation, qrCode: true}, authentication: passed})), ['DRAWN_QR_CODE', 'DMARC_PASS']);
		assert.deepEqual(names(scoreResults({...disguised, authentication: passed, parseError: 'too many parts'})), ['DECEPTIVE_LINK', 'BRAND_IN_DOMAIN', 'MIME_TOO_COMPLEX', 'INVISIBLE_CHARACTERS', 'MIXED_SCRIPT_WORDS', 'STYLED_LETTERS']);
		assert.deepEqual(names(scoreResults({...disguised, authentication: {score: {tests: [{name: 'SPF_PASS', score: -0.5}]}}})), ['DECEPTIVE_LINK', 'BRAND_IN_DOMAIN', 'INVISIBLE_CHARACTERS', 'MIXED_SCRIPT_WORDS', 'STYLED_LETTERS', 'SPF_PASS']);
	});

	it('gives a message with a link to a site blocked as phishing or malware no credit, but for the allowlist\'s and a truth source\'s', () => {
		const authentication = {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'SPF_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}};
		const results = {
			classification: {probability: 0},
			phishing: [{type: 'malicious_domain', message: 'Link hostname x.example is blocked'}],
			authentication,
		};
		const result = scoreResults(results);
		assert.equal(result.score, DEFAULT_SCORES.maliciousDomain);
		assert.equal(result.isSpam, true);
		assert.deepEqual(result.tests.map(test => [test.name, test.score]), [['BAYES_00', 0], ['MALICIOUS_DOMAIN', 6]]);
		assert.equal(result.tests[0].description, 'Classifier spam probability 0.0% (no credit: it links to a site blocked as phishing or malware)');
		// (the credits count without it)
		assert.equal(scoreResults({...results, phishing: []}).score, -5);
		// (and the receiver's own trust still does)
		assert.equal(scoreResults({...results, reputation: {isAllowlisted: true, allowlistValue: 'x'}}).score, DEFAULT_SCORES.maliciousDomain + DEFAULT_SCORES.allowlisted);
		assert.equal(scoreResults({...results, reputation: {isTruthSource: true, truthSourceValue: 'x'}}).score, DEFAULT_SCORES.maliciousDomain + DEFAULT_SCORES.truthSource);
		// (nor when its points are turned off)
		assert.equal(scoreResults(results, {scores: {maliciousDomain: 0}}).score, -5);
		// (a message not read whole says so first)
		assert.match(scoreResults({...results, parseError: 'too many parts'}).tests[0].description, /no credit: the message was not read whole\)$/);
		// (nor for a link only in a message it carries)
		assert.equal(scoreResults({...results, phishing: [{...results.phishing[0], quoted: true}]}).score, DEFAULT_SCORES.maliciousDomain - 5);
	});

	it('gives a message whose display name and subject both claim a brand it is not from no credit', () => {
		const results = {
			classification: {probability: 0.97},
			authentication: {score: {tests: [{name: 'SPF_PASS', score: -0.5}, {name: 'DKIM_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}},
			arbitrary: {
				rules: [{
					name: 'FROM_NAME_BRAND', score: 2, message: 'Display name says "docusign" but the message is from bakery.example', subject: true,
				}],
			},
		};
		const result = scoreResults(results);
		assert.equal(result.isSpam, true);
		assert.deepEqual(result.tests.map(test => test.name), ['BAYES_95', 'FROM_NAME_BRAND']);
		const ham = scoreResults({...results, classification: {probability: 0.001}});
		assert.equal(ham.score, 2);
		assert.equal(ham.tests[0].description, 'Classifier spam probability 0.1% (no credit: its display name and its subject claim a brand it is not from)');
		// (when only its display name does, its classifier keeps its credit
		//  but its authentication earns none, see the next test; all of it
		//  when the rule's points are turned off)
		const named = {...results, arbitrary: {rules: [{...results.arbitrary.rules[0], subject: false}]}};
		assert.deepEqual(scoreResults(named).tests.map(test => test.name), ['BAYES_95', 'FROM_NAME_BRAND']);
		assert.equal(scoreResults({...named, classification: {probability: 0.001}}).score, -0.5);
		assert.equal(scoreResults(results, {scores: {FROM_NAME_BRAND: 0}}).isSpam, false);
		// (and the receiver's own trust still counts)
		assert.equal(scoreResults({...results, reputation: {isAllowlisted: true, allowlistValue: 'x'}}).isSpam, false);
	});

	it('gives a message sent straight from a rented cloud server without authenticating no credit, so it is spam', () => {
		const results = {
			classification: {probability: 0},
			authentication: {score: {tests: [{name: 'SPF_PASS', score: -0.5}]}},
			arbitrary: {rules: [{name: 'CLOUD_SERVER', score: 5, message: 'Sent straight from a rented cloud server'}]},
		};
		const result = scoreResults(results);
		assert.equal(result.score, 5);
		assert.equal(result.isSpam, true);
		assert.match(result.tests[0].description, /no credit: it was sent straight from a rented cloud server without authenticating\)$/);
		// (nor when its points are turned off)
		assert.equal(scoreResults(results, {scores: {CLOUD_SERVER: 0}}).score, -3);
		// (and the receiver's own trust still counts)
		assert.equal(scoreResults({...results, reputation: {isAllowlisted: true, allowlistValue: 'x'}}).score, 5 + DEFAULT_SCORES.allowlisted);
	});

	it('gives a message that passes for another domain from an address under no top-level domain no credit', () => {
		const results = {
			classification: {probability: 0.991},
			authentication: {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'SPF_PASS', score: -0.5}]}},
			arbitrary: {rules: [{name: 'FROM_UNKNOWN_TLD', score: 4, message: 'The From address is under .zzq, which is no top-level domain, in a message that passes for another domain'}]},
		};
		const result = scoreResults(results);
		assert.equal(result.isSpam, true);
		assert.deepEqual(names(result), ['BAYES_99', 'FROM_UNKNOWN_TLD']);
		// (with words the classifier finds ordinary it takes one sign more: a
		//  signature that fails, a brand's name)
		const ham = scoreResults({...results, classification: {probability: 0.001}});
		assert.equal(ham.score, 4);
		assert.equal(ham.isSpam, false);
		assert.equal(scoreResults({...results, classification: {probability: 0.001}, authentication: {score: {tests: [{name: 'SPF_PASS', score: -0.5}, {name: 'DKIM_FAIL', score: 1}]}}}).isSpam, true);
		assert.equal(ham.tests[0].description, 'Classifier spam probability 0.1% (no credit: its From address is under no top-level domain, so what passes is another domain\'s)');
		// (with its credit when the rule's points are turned off, as before it)
		const before = scoreResults(results, {scores: {FROM_UNKNOWN_TLD: 0}});
		assert.equal(before.isSpam, false);
		assert.deepEqual(names(before), ['BAYES_99', 'DKIM_PASS', 'SPF_PASS']);
		// (and the receiver's own trust still counts)
		assert.equal(scoreResults({...results, reputation: {isAllowlisted: true, allowlistValue: 'x'}}).isSpam, false);
	});

	it('stops the classifier\'s points at 4 for mail that keeps the credit of passing DMARC', () => {
		const passing = {score: {tests: [{name: 'SPF_PASS', score: -0.5}, {name: 'DKIM_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}};
		// (a shop's offer the classifier is sure of, with a page attached and
		//  no Message-ID: 6.25 + 1 + 0.5 - 2.5 was spam)
		const results = {
			classification: {probability: 0.9995},
			authentication: passing,
			attachments: [{type: 'html_attachment', message: 'HTML attachment stock.html'}],
			arbitrary: {rules: [{name: 'MISSING_MESSAGE_ID', score: 0.5, message: 'No Message-ID header'}]},
		};
		const result = scoreResults(results);
		assert.equal(result.score, 3);
		assert.equal(result.isSpam, false);
		assert.deepEqual(result.tests[0], {name: 'BAYES_999', score: 4, description: 'Classifier spam probability 100.0% (at most 4 points: the sender passes DMARC)'});
		assert.equal(DEFAULT_SCORES.bayesSpamAuthenticated, 4);
		// (alone, and with a display name that shows another's address)
		assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: passing}).score, 1.5);
		assert.equal(scoreResults({...results, attachments: [], arbitrary: {rules: [{name: 'FROM_NAME_OTHER_ADDRESS', score: 2.5, message: 'Display name shows another address'}]}}).isSpam, false);

		// (not points below it, which stay as they are)
		for (const probability of [0.5, 0.9, 0.97]) {
			const points = scoreResults({classification: {probability}}).score;
			assert.ok(points < 4, String(probability));
			assert.equal(scoreResults({classification: {probability}, authentication: passing}).score, Math.round((points - 2.5) * 100) / 100, String(probability));
		}

		// (nor mail that does not pass DMARC, whose words mark it as before: a
		//  domain with no DMARC record that passes SPF and DKIM, but with
		//  another's signature)
		const unsigned = {dmarc: {status: {result: 'none'}}, dkim: {aligned: null}, score: {tests: [{name: 'SPF_PASS', score: -0.5}, {name: 'DKIM_PASS', score: -0.5}]}};
		const unlisted = scoreResults({...results, authentication: unsigned});
		assert.equal(unlisted.score, 6.75);
		assert.equal(unlisted.tests[0].description, 'Classifier spam probability 100.0%');
		// (one its own domain signed, which has no DMARC record, is its
		//  sender's word as one that passes DMARC is: a newsletter the
		//  classifier is sure of)
		const signed = {...unsigned, dkim: {aligned: 'news.example'}};
		const own = scoreResults({classification: {probability: 0.9995}, authentication: signed});
		assert.equal(own.score, 3);
		assert.equal(own.isSpam, false);
		assert.equal(own.tests[0].description, 'Classifier spam probability 100.0% (at most 4 points: the sender\'s domain signed it and has no DMARC record)');
		// (not where the record says the mail fails, nor without the credit:
		//  there the classifier alone stops short of the threshold, see below)
		assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: {...signed, dmarc: {status: {result: 'fail'}}}}).score, 4.5);
		assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: signed}, {scores: {DKIM_PASS: 0}}).score, 4.5);
		assert.equal(scoreResults({...results, authentication: {...signed, dmarc: {status: {result: 'fail'}}}}).score, 6.75);
		assert.equal(scoreResults({classification: {probability: 0.9995}}).score, DEFAULT_SCORES.bayesSpam);
		// (nor a pass that earns no DMARC_PASS, as one that rests on a
		//  signature of part of the body does)
		assert.equal(scoreResults({...results, authentication: {dmarc: {status: {result: 'pass'}}, score: {tests: [{name: 'SPF_PASS', score: -0.5}]}}}).score, 7.25);

		// (with a finding of the message's own they still mark it: a link
		//  that shows one site and goes to another)
		const linked = scoreResults({classification: {probability: 0.9995}, authentication: {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}}, phishing: [{type: 'deceptive_link', message: 'Link shows a.example but goes to b.example'}]});
		assert.equal(linked.score, 5);
		assert.equal(linked.isSpam, true);

		// (nor in a message that earns no credit, which is not its sender's
		//  word: one that links to a blocked site, one whose display name and
		//  subject claim a brand it is not from)
		const blocked = scoreResults({classification: {probability: 0.9995}, authentication: passing, phishing: [{type: 'malicious_domain', message: 'Link hostname x.example is blocked'}]});
		assert.equal(blocked.score, DEFAULT_SCORES.bayesSpam + DEFAULT_SCORES.maliciousDomain);
		const claimed = scoreResults({
			classification: {probability: 0.9995},
			authentication: passing,
			arbitrary: {
				rules: [{
					name: 'FROM_NAME_BRAND', score: 2, message: 'Display name says a brand', subject: true,
				}],
			},
		});
		assert.equal(claimed.score, DEFAULT_SCORES.bayesSpam + 2);
		// (nor under the name of a brand the message is not from, whose DMARC
		//  pass is a provider of mailboxes' or a domain bought to send it:
		//  its authentication earns no credit, and with the classifier sure
		//  of it the message is spam)
		const brand = {
			name: 'FROM_NAME_BRAND', score: 2, message: 'Display name says a brand', subject: false,
		};
		const named = rules => scoreResults({classification: {probability: 0.9995}, authentication: passing, arbitrary: {rules}});
		for (const rules of [[{...brand, mailbox: true}], [brand]]) {
			assert.equal(named(rules).tests.find(test => test.name === 'BAYES_999').score, DEFAULT_SCORES.bayesSpam);
			assert.equal(named(rules).score, 8.25);
			assert.equal(named(rules).isSpam, true);
		}

		// (a classifier less sure of it does not mark it)
		assert.equal(scoreResults({classification: {probability: 0.9}, authentication: passing, arbitrary: {rules: [brand]}}).isSpam, false);

		// (the cap is a setting key, as the two ends are; and gone with the
		//  credit when DMARC_PASS is set to none)
		assert.equal(scoreResults(results, {scores: {bayesSpamAuthenticated: 3}}).score, 2);
		assert.equal(scoreResults(results, {scores: {bayesSpamAuthenticated: DEFAULT_SCORES.bayesSpam}}).score, 5.25);
		assert.equal(scoreResults(results, {scores: {DMARC_PASS: 0}}).score, 6.75);
	});

	it('stops the classifier\'s points at 4 for mail whose DMARC check met a DNS error', () => {
		const unchecked = {dmarc: {status: {result: 'temperror'}}, spf: {status: {result: 'temperror'}}, score: {tests: []}};
		const result = scoreResults({classification: {probability: 0.9995}, authentication: unchecked});
		assert.equal(result.score, 4);
		assert.equal(result.isSpam, false);
		assert.equal(result.tests[0].description, 'Classifier spam probability 100.0% (at most 4 points: the DMARC check met a DNS error)');
		// (a finding of its own still marks it)
		assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: unchecked, arbitrary: {rules: [{name: 'SUBJECT_BRAND', score: 3, message: 'The subject names a brand'}]}}).isSpam, true);
		// (not mail the check was made for, or one that earns no credit: sent
		//  straight from a rented cloud server)
		for (const result of ['none', 'fail', 'permerror']) {
			const checked = {dmarc: {status: {result}}, score: {tests: []}};
			assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: checked, attachments: [{type: 'html_attachment', message: 'HTML attachment stock.html'}]}).score, DEFAULT_SCORES.bayesSpam + 1, result);
		}

		assert.equal(scoreResults({classification: {probability: 0.9995}, authentication: unchecked, arbitrary: {rules: [{name: 'CLOUD_SERVER', score: 5, message: 'Sent straight from a rented cloud server'}]}}).score, DEFAULT_SCORES.bayesSpam + 5);
	});

	it('does not mark mail a server checked the sender of as spam on the classifier\'s word alone', () => {
		const sure = {probability: 0.9995};
		const tests = names => ({score: {tests: names.map(([name, score]) => ({name, score}))}});
		// (nothing else found: half a point short of the threshold, whatever
		//  the sender passes or has no record for)
		const none = {spf: {status: {result: 'none'}}, dmarc: {status: {result: 'none'}}, ...tests([])};
		const alone = scoreResults({classification: sure, authentication: none});
		assert.equal(alone.score, 4.5);
		assert.equal(alone.isSpam, false);
		assert.deepEqual(alone.tests, [{name: 'BAYES_999', score: 4.5, description: 'Classifier spam probability 100.0% (at most 4.5 points: nothing else was found, and the classifier alone marks no mail as spam)'}]);
		assert.equal(scoreResults({classification: sure, authentication: none}, {threshold: 6}).score, 5.5);
		// (the small signs any sender's software leaves count toward it, and
		//  do not mark the message with it)
		const signs = [{name: 'MISSING_MESSAGE_ID', score: 0.5, message: 'No Message-ID header'}, {name: 'MISSING_DATE', score: 0.5, message: 'No Date header'}];
		const bare = scoreResults({classification: sure, authentication: none, arbitrary: {rules: signs}});
		assert.equal(bare.score, 4.5);
		assert.equal(bare.tests[0].score, 3.5);
		// (so many of them that nothing is left for it)
		assert.equal(scoreResults({classification: sure, authentication: none, arbitrary: {rules: signs}}, {threshold: 1}).tests[0].score, 0);

		// (a mailing service's or a forwarder's servers sent it, for a domain
		//  not set up with them: failing DMARC is no finding of its own there)
		const service = {
			spf: {status: {result: 'pass'}}, dkim: {status: {result: 'pass'}}, dmarc: {status: {result: 'fail'}}, ...tests([['DKIM_PASS', -0.5], ['SPF_PASS', -0.5], ['DMARC_FAIL', 1]]),
		};
		assert.equal(scoreResults({classification: sure, authentication: service}).score, 4.5);
		const strict = {spf: {status: {result: 'pass'}}, dmarc: {status: {result: 'fail'}}, ...tests([['SPF_PASS', -0.5], ['DMARC_FAIL', 3.5]])};
		const sent = scoreResults({classification: sure, authentication: strict});
		assert.equal(sent.score, 4.5);
		assert.equal(sent.tests.find(test => test.name === 'BAYES_999').score, 1.5);
		// (by its credit alone, of results with no status)
		assert.equal(scoreResults({classification: sure, authentication: tests([['DKIM_PASS', -0.5], ['DMARC_FAIL', 3.5]])}).isSpam, false);
		assert.equal(scoreResults({classification: sure, authentication: {dkim: {status: {result: 'pass'}}, ...tests([['DMARC_FAIL', 3.5]])}}).isSpam, false);

		// (a sender that passes nothing and fails: its From address is not its
		//  own, and the classifier's word counts with that)
		const forged = {
			spf: {status: {result: 'softfail'}}, dkim: {status: {result: 'none'}}, dmarc: {status: {result: 'fail'}}, ...tests([['DMARC_FAIL', 3.5]]),
		};
		assert.equal(scoreResults({classification: sure, authentication: forged}).score, DEFAULT_SCORES.bayesSpam + 3.5);
		assert.equal(scoreResults({classification: sure, authentication: {spf: {status: {result: 'softfail'}}, ...tests([['SPF_SOFTFAIL', 1]])}}).isSpam, true);

		// (anything else found counts with it as before: a link, a claim on a
		//  brand, a language model's verdict)
		const found = [
			{phishing: [{type: 'deceptive_link', message: 'Link shows a.example but goes to b.example'}]},
			{arbitrary: {rules: [{name: 'SUBJECT_BRAND', score: 3, message: 'The subject names a brand'}]}},
			{llm: {verdict: 'spam', confidence: 0.9, provider: 'ollama'}},
		];
		for (const finding of found) {
			const result = scoreResults({classification: sure, authentication: service, ...finding});
			assert.equal(result.tests[0].score, DEFAULT_SCORES.bayesSpam, JSON.stringify(finding));
			assert.equal(result.isSpam, true, JSON.stringify(finding));
		}

		// (of results with no points of their own)
		assert.equal(scoreResults({classification: sure, authentication: {spf: {status: {result: 'pass'}}}}).score, 4.5);
		// (nor is it held back for a sender no name answers for)
		assert.equal(scoreResults({classification: sure, authentication: none, arbitrary: {rules: [], unnamedHost: true}}).score, DEFAULT_SCORES.bayesSpam);
		assert.equal(scoreResults({classification: sure, authentication: none, arbitrary: {rules: [], unnamedHost: false}}).score, 4.5);

		// (not a finding worth less than a point: a language model that is
		//  all but unsure)
		const unsure = scoreResults({classification: sure, authentication: none, llm: {verdict: 'spam', confidence: 0.05, provider: 'ollama'}});
		assert.equal(unsure.isSpam, false);
		assert.equal(unsure.score, 4.5);

		// (a classifier that says ham, and a scan no server checked the sender
		//  of, are as they were)
		assert.equal(scoreResults({classification: {probability: 0.001}, authentication: none}).score, -DEFAULT_SCORES.bayesHam);
		assert.equal(scoreResults({classification: sure}).isSpam, true);
		assert.equal(scoreResults({classification: sure, authentication: null}).isSpam, true);
	});

	it('gives a message whose From address and subject claim a brand no credit over a link that shows one site and goes to another', () => {
		const passing = {score: {tests: [{name: 'SPF_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}};
		const rule = {name: 'FROM_ADDRESS_BRAND', score: 2, message: 'The From address and the subject name "american express" but the message is from billing.example'};
		const link = {type: 'deceptive_link', message: 'Link shows a.example but goes to b.example'};
		const claimed = scoreResults({
			classification: {probability: 0.03}, authentication: passing, phishing: [link], arbitrary: {rules: [rule]},
		});
		assert.equal(claimed.score, 5);
		assert.equal(claimed.isSpam, true);
		assert.ok(claimed.tests.every(test => test.score >= 0));
		assert.ok(claimed.tests.some(test => test.description.endsWith('(no credit: its From address and its subject claim a brand it is not from, over a link that shows one site and goes to another)')));
		// (the address and the subject alone keep the credit, and the
		//  classifier is still held back: a service's address for one of its
		//  customers is named so too)
		const service = scoreResults({classification: {probability: 0.9995}, authentication: passing, arbitrary: {rules: [rule]}});
		assert.equal(service.tests[0].score, DEFAULT_SCORES.bayesSpamAuthenticated);
		assert.equal(service.score, 4);
		assert.equal(service.isSpam, false);
		// (nor does the link alone take it)
		assert.equal(scoreResults({classification: {probability: 0.03}, authentication: passing, phishing: [link]}).isSpam, false);
	});
	it('gives a message whose subject writes a brand with digits for letters no credit, so it is spam', () => {
		const results = {
			classification: {probability: 0.001},
			authentication: {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'SPF_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}},
			arbitrary: {rules: [{name: 'SUBJECT_LOOKALIKE', score: 3, message: 'The subject writes "amazon" with digits for letters'}]},
		};
		const result = scoreResults(results);
		// (its authentication takes nothing off, as the platform's is not the sender's)
		assert.equal(result.score, 3);
		assert.equal(result.tests[0].description, 'Classifier spam probability 0.1% (no credit: its subject writes a brand it is not from with digits for letters)');
		assert.equal(scoreResults(results, {scores: {SUBJECT_LOOKALIKE: 0}}).tests[0].description.includes('no credit'), false);
	});
	it('gives a message whose display name writes a brand with lookalike letters no credit, so it is spam', () => {
		const results = {
			classification: {probability: 0.001},
			authentication: {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'SPF_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}]}},
			arbitrary: {rules: [{name: 'FROM_NAME_BRAND', score: 2, message: 'Display name says "paypal" but the message is from notice.example'}, {name: 'FROM_NAME_LOOKALIKE', score: 3, message: 'Display name writes "paypal" with lookalike letters'}]},
		};
		const result = scoreResults(results);
		assert.equal(result.score, 5);
		assert.equal(result.isSpam, true);
		assert.equal(result.tests[0].description, 'Classifier spam probability 0.1% (no credit: its display name writes a brand it is not from with lookalike letters)');
		// (with the classifier's credit when the rule's points are turned off,
		//  as a name in plain letters has it, but none for authentication)
		const plain = scoreResults(results, {scores: {FROM_NAME_LOOKALIKE: 0}});
		assert.equal(plain.score, -0.5);
		assert.equal(plain.isSpam, false);
		// (and the receiver's own trust still counts)
		assert.equal(scoreResults({...results, reputation: {isAllowlisted: true, allowlistValue: 'x'}}).isSpam, false);
	});

	it('gives authentication no credit under a display name that claims a brand it is not from', () => {
		const passing = {score: {tests: [{name: 'DKIM_PASS', score: -0.5}, {name: 'SPF_PASS', score: -0.5}, {name: 'DMARC_PASS', score: -1.5}, {name: 'ARC_PASS', score: -0.5}]}};
		const brand = {name: 'FROM_NAME_BRAND', score: 2, message: 'Display name says "facebook" but the message is from login-notice.example'};
		// (a domain bought to send it, which the classifier is fairly sure of:
		//  3.7 + 2 - 3 was not spam)
		const result = scoreResults({classification: {probability: 0.97}, authentication: passing, arbitrary: {rules: [brand]}});
		assert.equal(result.isSpam, true);
		assert.deepEqual(result.tests.map(test => test.name), ['BAYES_95', 'FROM_NAME_BRAND']);
		// (the classifier keeps its credit, and the receiver's own trust counts)
		assert.equal(scoreResults({classification: {probability: 0.001}, authentication: passing, arbitrary: {rules: [brand]}}).score, -0.5);
		assert.equal(scoreResults({
			classification: {probability: 0.97}, authentication: passing, arbitrary: {rules: [brand]}, reputation: {isAllowlisted: true, allowlistValue: 'x'},
		}).isSpam, false);
		// (as before without the claim, or with its points turned off)
		assert.equal(scoreResults({classification: {probability: 0.97}, authentication: passing}).isSpam, false);
		assert.equal(scoreResults({classification: {probability: 0.97}, authentication: passing, arbitrary: {rules: [brand]}}, {scores: {FROM_NAME_BRAND: 0}}).isSpam, false);
		// (nor one an alias service its user runs forwards, which keeps its
		//  credit)
		assert.equal(scoreResults({classification: {probability: 0.97}, authentication: passing, arbitrary: {rules: [{...brand, forwarded: true}]}}).isSpam, false);
	});

	it('gives a message that claims a brand with characters hidden in its text no credit', () => {
		const results = {
			classification: {probability: 0.1},
			obfuscation: {invisible: 12},
			authentication: {score: {tests: []}},
			arbitrary: {rules: [{name: 'SUBJECT_BRAND', score: 3, message: 'The subject names "apple" but the message is from cloud-notice.example and does not authenticate'}]},
		};
		const result = scoreResults(results);
		assert.equal(result.score, 5);
		assert.equal(result.isSpam, true);
		assert.match(result.tests[0].description, /no credit: it claims a brand it is not from, with characters hidden inside its text/);
		// (not without the claim, or without the hidden characters)
		assert.equal(scoreResults({...results, arbitrary: {rules: []}}).isSpam, false);
		assert.equal(scoreResults({...results, obfuscation: {}}).isSpam, false);
	});

	it('adds or removes points for the language model\'s verdict, scaled by confidence', () => {
		const spam = scoreResults({
			llm: {
				verdict: 'phishing', confidence: 0.5, model: 'qwen', reasons: ['urgent'],
			},
		});
		assert.deepEqual(spam.tests, [{name: 'LLM_PHISHING', score: DEFAULT_SCORES.llmSpam / 2, description: 'qwen says phishing (50%): urgent'}]);
		const ham = scoreResults({
			llm: {
				verdict: 'ham', confidence: 1, provider: 'ollama', reasons: [],
			},
		});
		assert.equal(ham.tests[0].score, -DEFAULT_SCORES.llmHam);
		assert.match(ham.tests[0].description, /^ollama says ham/);
		assert.equal(scoreResults({llm: {verdict: 'spam', confidence: 1, provider: 'x'}}).tests[0].description, 'x says spam (100%)');
		assert.deepEqual(names(scoreResults({llm: {verdict: null, error: 'down'}})), []);
		// A message that instructs AI filters gets no ham credit from the model, only the rule's points.
		const injection = {arbitrary: {rules: [{name: 'PROMPT_INJECTION', score: 3, message: 'm'}]}};
		assert.deepEqual(names(scoreResults({...injection, llm: {verdict: 'ham', confidence: 0.9, provider: 'x'}})), ['PROMPT_INJECTION']);
		assert.deepEqual(names(scoreResults({...injection, llm: {verdict: 'phishing', confidence: 0.9, provider: 'x'}})), ['PROMPT_INJECTION', 'LLM_PHISHING']);
	});

	it('decides accept, tag or reject with custom scores and thresholds', () => {
		const results = {attachments: [{type: 'macro', message: 'm'}]};
		assert.equal(scoreResults(results).action, 'accept');
		assert.equal(scoreResults(results, {threshold: 4}).action, 'tag');
		assert.equal(scoreResults(results, {scores: {macro: 20}}).action, 'reject');
		// A test name sets that test's points, including rules with fixed scores.
		assert.equal(scoreResults(results, {scores: {MACRO_ATTACHMENT: 0.5}}).score, 0.5);
		assert.equal(scoreResults({arbitrary: {rules: [{name: 'FROM_NAME_BRAND', score: 2, message: 'm'}]}}, {scores: {FROM_NAME_BRAND: 7}}).action, 'tag');
		assert.equal(scoreResults(results, {threshold: 1, rejectThreshold: 3}).action, 'reject');
		assert.equal(scoreResults().score, 0);
	});

	it('counts each test once and ignores non-numeric scores', () => {
		const result = scoreResults({arbitrary: {rules: [{name: 'X', score: 1}, {name: 'X', score: 1}, {name: 'Y', score: Number.NaN}]}});
		assert.deepEqual(names(result), ['X']);
	});

	it('scores no results or options as nothing', () => {
		assert.deepEqual(scoreResults(null, null), {
			score: 0, threshold: 5, rejectThreshold: 15, isSpam: false, action: 'accept', tests: [],
		});
	});
});

describe('headers', () => {
	const result = {
		score: 7.25, threshold: 5, isSpam: true, action: 'tag', tests: [{name: 'BAYES_99'}, {name: 'DECEPTIVE_LINK'}],
	};

	it('makes SpamAssassin-style headers', () => {
		const headers = Object.fromEntries(spamHeaders(result, {version: '7.0.0'}));
		assert.deepEqual(headers, {
			'X-Spam-Flag': 'YES',
			'X-Spam-Score': '7.3',
			'X-Spam-Level': '*******',
			'X-Spam-Status': 'Yes, score=7.3 required=5.0 tests=BAYES_99,DECEPTIVE_LINK version=7.0.0',
			'X-Spam-Action': 'tag',
		});
		const ham = Object.fromEntries(spamHeaders({
			score: -2, threshold: 5, isSpam: false, action: 'accept', tests: [],
		}));
		assert.equal(ham['X-Spam-Level'], '');
		assert.equal(ham['X-Spam-Status'], 'No, score=-2.0 required=5.0 tests=none');
		assert.equal(ham['X-Spam-Virus-Scan'], undefined);
		const unscanned = Object.fromEntries(spamHeaders({...result, results: {virusScanErrors: [{filename: 'a.zip', error: 'timed out'}]}}));
		assert.equal(unscanned['X-Spam-Virus-Scan'], 'failed');
	});

	it('folds long header values', () => {
		const folded = foldHeader('X-Spam-Status', `Yes, ${'TEST_NAME,'.repeat(30)}`);
		assert.ok(folded.split('\r\n').every(line => line.length <= 80));
		assert.ok(folded.split('\r\n').slice(1).every(line => line.startsWith('\t')));
		assert.equal(foldHeader('X', 'short', '\n'), 'X: short');
		assert.equal(foldHeader('X', 'a'.repeat(100)), `X: ${'a'.repeat(100)}`);
	});

	it('adds headers, removes forged ones and tags the subject, keeping the body byte for byte', () => {
		const body = Buffer.from([0xC3, 0xA9, 0x0D, 0x0A, 0xFF]);
		const raw = Buffer.concat([Buffer.from('X-Spam-Flag: NO\r\nX-Spam-Status: No,\r\n forged\r\nSubject: Hello\r\n there\r\nFrom: a@example.org\r\n\r\n'), body]);
		const out = rewriteMessage(raw, [['X-Spam-Flag', 'YES'], ['X-Note', 'café']], {subjectTag: '[SPAM]'});
		const text = out.toString('latin1');
		assert.equal((text.match(/X-Spam-Flag/g) || []).length, 1);
		assert.ok(!text.includes('forged'));
		assert.ok(text.includes('Subject: [SPAM] Hello\r\n there'));
		assert.equal(out.subarray(out.length - body.length).compare(body), 0);
		assert.ok(out.toString('utf8').includes('X-Note: café'));
		const twice = rewriteMessage(out, [], {subjectTag: '[SPAM]'}).toString();
		// (a tag that is not ASCII as an encoded word, and on one line)
		const encoded = `=?UTF-8?B?${Buffer.from('[垃圾]').toString('base64')}?=`;
		assert.match(rewriteMessage(raw, [], {subjectTag: '[垃圾]'}).toString('latin1'), new RegExp(`^Subject: ${encoded.replaceAll(/[?=+]/g, String.raw`\$&`)} `, 'm'));
		const injected = rewriteMessage('From: a@example.org\r\n\r\nbody', [], {subjectTag: '[S]\r\nBcc: x@example.org'}).toString();
		assert.doesNotMatch(injected, /^Bcc:/m);
		assert.match(injected, /^Subject: \[S] Bcc: x@example\.org\r$/m);
		assert.equal((twice.match(/\[SPAM]/g) || []).length, 1);
	});

	it('handles LF line endings, missing subjects, header-only messages and strings', () => {
		const lf = rewriteMessage('From: a@example.org\n\nbody\n', [['X-Spam-Flag', 'NO']], {subjectTag: '[SPAM]'}).toString();
		assert.equal(lf, 'X-Spam-Flag: NO\nFrom: a@example.org\nSubject: [SPAM]\n\nbody\n');
		assert.equal(rewriteMessage('From: a@example.org', [['X-A', '1']]).toString(), 'X-A: 1\r\nFrom: a@example.org\r\n\r\n');
		assert.equal(rewriteMessage('From: a@example.org\r\n', [], {remove: /^from$/i}).toString(), '\r\n');
		assert.equal(rewriteMessage('', [['X-A', '1']]).toString(), 'X-A: 1\r\n\r\n');
		assert.equal(rewriteMessage('From: a@example.org\n', [['X-A', '1']]).toString(), 'X-A: 1\nFrom: a@example.org\n\n');
		assert.deepEqual(splitMessage(Buffer.from('A: b\r\n')), {header: 'A: b', body: Buffer.alloc(0), newline: '\r\n'});
	});
});

describe('thresholds', () => {
	it('rejects only spam when the reject threshold is below the spam threshold', () => {
		const below = scoreResults({viruses: [{message: 'x'}]}, {threshold: 200, scores: {virus: 16}});
		assert.deepEqual([below.isSpam, below.action], [false, 'accept']);
		const above = scoreResults({viruses: [{message: 'x'}]}, {threshold: 10, rejectThreshold: 5, scores: {virus: 16}});
		assert.deepEqual([above.isSpam, above.action], [true, 'reject']);
	});
});
