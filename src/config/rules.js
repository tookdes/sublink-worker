/**
 * Rule Definitions
 * Contains unified rule structure, default pinned overrides, and predefined rule sets
 */

export const CUSTOM_RULES = [];

export const DEFAULT_RULE_PRESET = 'comprehensive';

// Personal pinned exceptions applied ahead of UNIFIED_RULES when using the
// default/comprehensive preset. Hardcoded node-specific rules (e.g. UK carrier
// WiFi Calling pinned to a single proxy in local clash.yaml) stay out of here
// so generated subscriptions remain portable across providers.
export const DEFAULT_RULE_OVERRIDES = [
	{
		outbound: 'REJECT',
		domain_suffix: ['ab.chatgpt.com', 'oaistatsig.com']
	},
	{
		outbound: 'DIRECT',
		domain: [
			'epdg.epc.mnc004.mcc204.pub.3gppnetwork.org',
			'265.com'
		],
		domain_suffix: [
			'zoho.com',
			'hybgzs.com',
			'opencode.ai',
			'tooktang.synology.me',
			'351028.xyz',
			// Must precede z.ai (Node Select) below.
			'zcode.z.ai',
			'google.cn',
			'g.cn',
			'googlecnapps.cn',
			'gstatic.cn',
			'gstaticcnapps.cn',
			'gvt1-cn.com',
			'gvt2-cn.com',
			'googleapis-cn.com',
			'test-ipv6.com',
			'tesla.cn'
		],
		domain_keyword: ['wechat']
	},
	{
		outbound: 'Node Select',
		site_rules: ['linuxdo', 'nodeseek'],
		domain: ['hoshino.maoxiong.cloud'],
		domain_suffix: [
			'grok.com',
			'z.ai',
			'parsec.app',
			'parsecgaming.com',
			'parsecusercontent.com',
			'cdn.devolutions.net',
			'static.pocketcasts.com',
			'valid.x86.fr',
			'api.itvshows.fr',
			'muyuan.do',
			'muse.ai',
			// Must precede default-DIRECT Apple group for iCloud gateway and location lookups.
			'gateway.icloud.com',
			'gspe1-ssl.ls.apple.com',
			'snowballsecurities.com',
			'ctm.net',
			'api.revenuecat.com',
			'browser-intake-datadoghq.com'
		],
		domain_wildcard: ['*ssl.ls.apple.com', 'mokexapp.*']
	}
];

export const UNIFIED_RULES = [
	{
		name: 'Private',
		site_rules: [],
		ip_rules: ['private']
	},
	{
		name: 'Heavy Download',
		domain: [
			'embyclub.maoxiong.cloud',
			'embyclub2.maoxiong.cloud',
			'pornemby.maoxiong.cloud',
			'download.pytorch.org'
		],
		domain_suffix: [
			'huggingface.co',
			'hf.co',
			'hf.space',
			'pythonhosted.org',
			'hath.network',
			'cdn-zlib.sk',
			'blob.core.windows.net'
		],
		site_rules: ['spankbang', 'z-library'],
		ip_rules: []
	},
	{
		name: 'AI Services',
		domain: [
			'api.cerebras.ai',
			'daily-cloudcode-pa.sandbox.googleapis.com'
		],
		domain_suffix: [
			'sentry.io',
			'anyrouter.top',
			'workos.com'
		],
		site_rules: ['category-ai-!cn'],
		ip_rules: [],
		ip_cidr: ['24.199.123.28/32', '64.23.132.171/32'],
		ip_asn: ['20473']
	},
	{
		name: 'Ad Block',
		site_rules: ['category-ads-all'],
		ip_rules: []
	},
	{
		name: 'Bilibili',
		site_rules: ['bilibili'],
		ip_rules: []
	},
	{
		name: 'Youtube',
		site_rules: ['youtube'],
		ip_rules: []
	},
	{
		name: 'Google',
		domain: ['services.googleapis.cn'],
		domain_suffix: ['xn--ngstr-lra8j.com', 'gstatic.com'],
		site_rules: ['google'],
		ip_rules: ['google']
	},
	{
		name: 'Location:CN',
		site_rules: ['geolocation-cn', 'cn'],
		ip_rules: ['cn']
	},
	{
		name: 'Telegram',
		site_rules: [],
		ip_rules: ['telegram']
	},
	{
		name: 'Github',
		site_rules: ['github', 'gitlab'],
		ip_rules: []
	},
	{
		name: 'Microsoft',
		site_rules: ['microsoft'],
		ip_rules: []
	},
	{
		name: 'Apple',
		site_rules: ['apple'],
		ip_rules: []
	},
	{
		name: 'Social Media',
		site_rules: ['facebook', 'instagram', 'tiktok', 'linkedin'],
		ip_rules: []
	},
	{
		name: 'Twitter',
		site_rules: ['twitter'],
		ip_rules: []
	},
	{
		name: 'Streaming',
		site_rules: ['netflix', 'hulu', 'disney', 'hbo', 'amazon', 'bahamut', 'spotify'],
		ip_rules: []
	},
	{
		name: 'Gaming',
		site_rules: ['steam', 'epicgames', 'ea', 'ubisoft', 'blizzard', 'playstation', 'nintendo'],
		ip_rules: []
	},
	{
		name: 'Education',
		site_rules: ['coursera', 'edx', 'udemy', 'khanacademy', 'category-scholar-!cn'],
		ip_rules: []
	},
	{
		name: 'Financial',
		site_rules: ['paypal', 'visa', 'mastercard', 'stripe', 'wise'],
		ip_rules: []
	},
	{
		name: 'Cloud Services',
		site_rules: ['aws', 'azure', 'digitalocean', 'heroku', 'dropbox'],
		ip_rules: []
	},
	{
		name: 'Non-China',
		site_rules: ['geolocation-!cn'],
		ip_rules: []
	}
];

// Rule names that should default to DIRECT instead of Node Select
export const DIRECT_DEFAULT_RULES = new Set(['Private', 'Location:CN', 'Bilibili', 'Apple']);
export const REJECT_ACTION_RULES = new Set(['Ad Block']);

export const PREDEFINED_RULE_SETS = {
	minimal: ['Location:CN', 'Private', 'Non-China'],
	balanced: ['Location:CN', 'Private', 'Non-China', 'Github', 'Google', 'Youtube', 'AI Services', 'Telegram'],
	comprehensive: UNIFIED_RULES.map(rule => rule.name)
};

const ALL_RULE_DEFINITIONS = [...DEFAULT_RULE_OVERRIDES, ...UNIFIED_RULES];

function buildRuleSetMap(field, ext) {
	return ALL_RULE_DEFINITIONS.reduce((acc, rule) => {
		(rule[field] || []).forEach(entry => {
			acc[entry] = `${entry}${ext}`;
		});
		return acc;
	}, {});
}

// Generate SITE_RULE_SETS and IP_RULE_SETS for sing-box .srs format
export const SITE_RULE_SETS = buildRuleSetMap('site_rules', '.srs');
export const IP_RULE_SETS = buildRuleSetMap('ip_rules', '.srs');

// Generate CLASH_SITE_RULE_SETS and CLASH_IP_RULE_SETS for Clash/mihomo .mrs format
export const CLASH_SITE_RULE_SETS = buildRuleSetMap('site_rules', '.mrs');
export const CLASH_IP_RULE_SETS = buildRuleSetMap('ip_rules', '.mrs');
