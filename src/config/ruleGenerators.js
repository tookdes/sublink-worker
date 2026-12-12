/**
 * Rule Generators
 * Functions for generating rules and rule sets
 */

import {
	DEFAULT_RULE_PRESET,
	DEFAULT_RULE_OVERRIDES,
	UNIFIED_RULES,
	PREDEFINED_RULE_SETS
} from './rules.js';
import {
	SITE_RULE_SET_BASE_URL,
	IP_RULE_SET_BASE_URL,
	CLASH_SITE_RULE_SET_BASE_URL,
	CLASH_IP_RULE_SET_BASE_URL
} from './ruleUrls.js';

function toStringArray(value) {
	if (Array.isArray(value)) {
		return value
			.filter(x => typeof x === 'string').map(x => x.trim())
			.filter(Boolean);
	}
	if (typeof value === 'string') {
		return value.split(',').map(x => x.trim()).filter(Boolean);
	}
	return [];
}

// Rule identifiers are interpolated into rule-set download URLs (e.g. `${BASE}${site}.srs`).
// To prevent SSRF / URL-injection (CWE-918) via user-supplied customRules, restrict
// site/ip identifiers to a conservative charset matching upstream rule-set filenames:
// letters, digits, hyphen, underscore, dot. We also reject `..` sequences and any
// leading dot to prevent path traversal within the base URL path.
const SAFE_RULE_ID_RE = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;

function sanitizeRuleIds(values) {
	return toStringArray(values).filter(v => SAFE_RULE_ID_RE.test(v) && !v.includes('..'));
}

// Restrict default pinned overrides to the default/comprehensive selection so
// callers requesting scoped subsets (e.g. "minimal" or ["Google"]) do not inherit
// unrelated site rule-sets like linuxdo or nodeseek.
export function resolveRuleSelection(selectedRules = []) {
	if (typeof selectedRules === 'string' && PREDEFINED_RULE_SETS[selectedRules]) {
		return {
			names: PREDEFINED_RULE_SETS[selectedRules],
			includeOverrides: selectedRules === DEFAULT_RULE_PRESET
		};
	}

	if (!selectedRules || (Array.isArray(selectedRules) && selectedRules.length === 0)) {
		return {
			names: PREDEFINED_RULE_SETS[DEFAULT_RULE_PRESET],
			includeOverrides: true
		};
	}

	const selectedSet = new Set(Array.isArray(selectedRules) ? selectedRules : []);
	const includeOverrides = Array.isArray(selectedRules)
		&& PREDEFINED_RULE_SETS[DEFAULT_RULE_PRESET].every(name => selectedSet.has(name));

	return {
		names: selectedRules,
		includeOverrides
	};
}

// Convert glob-style DOMAIN-WILDCARD patterns (* and ?) to anchored RE2 regex
// for engines without native wildcard matchers (such as sing-box).
export function wildcardToRegex(pattern) {
	const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
	return `^${escaped.replace(/\*/g, '.*').replace(/\?/g, '.')}$`;
}

const SINGBOX_REQUIRED_DNS_RULE_SETS = ['geolocation-cn', 'cn', 'geolocation-!cn'];

function collectRuleSetIds(selectedNames, includeOverrides, customRules, requiredSiteRuleSets = []) {
	const selectedSet = new Set(selectedNames);
	const siteRuleSets = new Set();
	const ipRuleSets = new Set();

	const addFromRule = (rule, sanitize = false) => {
		const sites = sanitize ? sanitizeRuleIds(rule.site) : (rule.site_rules || []);
		const ips = sanitize ? sanitizeRuleIds(rule.ip) : (rule.ip_rules || []);
		sites.forEach(site => siteRuleSets.add(site));
		ips.forEach(ip => ipRuleSets.add(ip));
	};

	if (includeOverrides) {
		DEFAULT_RULE_OVERRIDES.forEach(rule => addFromRule(rule));
	}

	UNIFIED_RULES.forEach(rule => {
		if (selectedSet.has(rule.name)) {
			addFromRule(rule);
		}
	});

	// Preserve first-seen order: selected routing sets first, engine-required sets before custom sets.
	requiredSiteRuleSets.forEach(site => siteRuleSets.add(site));

	if (Array.isArray(customRules)) {
		customRules.forEach(rule => addFromRule(rule, true));
	}

	return { siteRuleSets: Array.from(siteRuleSets), ipRuleSets: Array.from(ipRuleSets) };
}

// Helper function to get outbounds based on selected rule names
export function getOutbounds(selectedRuleNames) {
	if (!selectedRuleNames || !Array.isArray(selectedRuleNames)) {
		return [];
	}
	return UNIFIED_RULES
		.filter(rule => selectedRuleNames.includes(rule.name))
		.map(rule => rule.name);
}

// Helper function to generate rules based on selected rule names
export function generateRules(selectedRules = [], customRules = []) {
	const { names, includeOverrides } = resolveRuleSelection(selectedRules);
	const selectedSet = new Set(names);
	const rules = [];

	if (Array.isArray(customRules)) {
		customRules.forEach(rule => {
			rules.push({
				site_rules: sanitizeRuleIds(rule.site),
				ip_rules: sanitizeRuleIds(rule.ip),
				domain: toStringArray(rule.domain),
				domain_suffix: toStringArray(rule.domain_suffix),
				domain_wildcard: toStringArray(rule.domain_wildcard),
				domain_keyword: toStringArray(rule.domain_keyword),
				ip_cidr: toStringArray(rule.ip_cidr),
				ip_asn: toStringArray(rule.ip_asn),
				src_ip_cidr: toStringArray(rule.src_ip_cidr),
				protocol: toStringArray(rule.protocol),
				outbound: rule.name
			});
		});
	}

	if (includeOverrides) {
		DEFAULT_RULE_OVERRIDES.forEach(rule => {
			rules.push({
				site_rules: rule.site_rules || [],
				ip_rules: rule.ip_rules || [],
				domain: rule.domain,
				domain_suffix: rule.domain_suffix,
				domain_wildcard: rule.domain_wildcard,
				domain_keyword: rule.domain_keyword,
				ip_cidr: rule.ip_cidr,
				ip_asn: rule.ip_asn,
				outbound: rule.outbound
			});
		});
	}

	UNIFIED_RULES.forEach(rule => {
		if (selectedSet.has(rule.name)) {
			rules.push({
				site_rules: rule.site_rules,
				ip_rules: rule.ip_rules,
				domain: rule.domain,
				domain_suffix: rule.domain_suffix,
				domain_wildcard: rule.domain_wildcard,
				domain_keyword: rule.domain_keyword,
				ip_cidr: rule.ip_cidr,
				ip_asn: rule.ip_asn,
				outbound: rule.name
			});
		}
	});

	return rules;
}

export function generateRuleSets(selectedRules = [], customRules = []) {
	const { names, includeOverrides } = resolveRuleSelection(selectedRules);
	// DNS rules require these sets even when their routing rules are not selected.
	const { siteRuleSets, ipRuleSets } = collectRuleSetIds(
		names,
		includeOverrides,
		customRules,
		SINGBOX_REQUIRED_DNS_RULE_SETS
	);

	const site_rule_sets = siteRuleSets.map(rule => ({
		tag: rule,
		type: 'remote',
		format: 'binary',
		url: `${SITE_RULE_SET_BASE_URL}${rule}.srs`,
	}));

	const ip_rule_sets = ipRuleSets.map(rule => ({
		tag: `${rule}-ip`,
		type: 'remote',
		format: 'binary',
		url: `${IP_RULE_SET_BASE_URL}${rule}.srs`,
	}));

	return { site_rule_sets, ip_rule_sets };
}

// Generate rule sets for Clash using .mrs format
export function generateClashRuleSets(selectedRules = [], customRules = [], useMrs = true) {
	const { names, includeOverrides } = resolveRuleSelection(selectedRules);
	const format = useMrs ? 'mrs' : 'yaml';
	const ext = useMrs ? '.mrs' : '.yaml';
	const requiredSiteRuleSets = names.includes('Non-China') ? [] : ['geolocation-!cn'];
	const { siteRuleSets, ipRuleSets } = collectRuleSetIds(
		names,
		includeOverrides,
		customRules,
		requiredSiteRuleSets
	);

	const site_rule_providers = {};
	const ip_rule_providers = {};

	siteRuleSets.forEach(rule => {
		site_rule_providers[rule] = {
			type: 'http',
			format,
			behavior: 'domain',
			url: `${CLASH_SITE_RULE_SET_BASE_URL}${rule}${ext}`,
			path: `./ruleset/${rule}${ext}`,
			interval: 86400
		};
	});

	ipRuleSets.forEach(rule => {
		ip_rule_providers[`${rule}-ip`] = {
			type: 'http',
			format,
			behavior: 'ipcidr',
			url: `${CLASH_IP_RULE_SET_BASE_URL}${rule}${ext}`,
			path: `./ruleset/${rule}-ip${ext}`,
			interval: 86400
		};
	});

	return { site_rule_providers, ip_rule_providers };
}
