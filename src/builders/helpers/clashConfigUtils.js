function emitField(rules, field, formatter, results) {
    rules.forEach(rule => {
        const values = rule[field];
        if (!Array.isArray(values) || values.length === 0) return;
        values.forEach(value => {
            if (!value) return;
            const line = formatter(value, rule);
            if (line) results.push(line);
        });
    });
}

export function emitClashRules(rules = [], translator) {
    if (!translator) {
        throw new Error('emitClashRules requires a translator function');
    }
    const results = [];
    const targetOf = (rule) => translator('outboundNames.' + rule.outbound);

    emitField(rules, 'src_ip_cidr', (cidr, r) => `SRC-IP-CIDR,${cidr},${targetOf(r)}`, results);

    // Short-circuit private IPs first; no-resolve ensures domain traffic skips DNS here.
    emitField(
        rules,
        'ip_rules',
        (ip, r) => (ip === 'private' ? `RULE-SET,private-ip,${targetOf(r)},no-resolve` : null),
        results
    );

    emitField(rules, 'domain', (domain, r) => `DOMAIN,${domain},${targetOf(r)}`, results);
    emitField(rules, 'domain_suffix', (suffix, r) => `DOMAIN-SUFFIX,${suffix},${targetOf(r)}`, results);
    emitField(rules, 'domain_wildcard', (wildcard, r) => `DOMAIN-WILDCARD,${wildcard},${targetOf(r)}`, results);
    emitField(rules, 'domain_keyword', (keyword, r) => `DOMAIN-KEYWORD,${keyword},${targetOf(r)}`, results);
    emitField(rules, 'site_rules', (site, r) => `RULE-SET,${site},${targetOf(r)}`, results);
    emitField(
        rules,
        'ip_rules',
        (ip, r) => (ip !== 'private' ? `RULE-SET,${ip}-ip,${targetOf(r)},no-resolve` : null),
        results
    );
    emitField(rules, 'ip_cidr', (cidr, r) => `IP-CIDR,${cidr},${targetOf(r)},no-resolve`, results);
    emitField(rules, 'ip_asn', (asn, r) => `IP-ASN,${asn},${targetOf(r)},no-resolve`, results);

    return results;
}

const normalize = (s) => typeof s === 'string' ? s.trim() : s;

export function sanitizeClashProxyGroups(config) {
    const groups = config['proxy-groups'] || [];
    if (!Array.isArray(groups) || groups.length === 0) {
        return;
    }
    const proxyNames = new Set((config.proxies || []).map(p => normalize(p?.name)).filter(Boolean));
    const groupNames = new Set(groups.map(g => normalize(g?.name)).filter(Boolean));
    const validNames = new Set(['DIRECT', 'REJECT'].map(normalize));
    proxyNames.forEach(n => validNames.add(n));
    groupNames.forEach(n => validNames.add(n));

    config['proxy-groups'] = groups.map(group => {
        if (!group || !Array.isArray(group.proxies)) return group;
        const normalizedProxies = group.proxies
            .map(x => typeof x === 'string' ? x.trim() : x)
            .filter(x => typeof x === 'string');
        const seen = new Set();
        const deduped = normalizedProxies.filter(value => {
            if (seen.has(value)) return false;
            seen.add(value);
            return true;
        });

        // If group uses providers, we cannot validate provider node names at build time.
        // Skip filtering to avoid incorrectly removing valid provider nodes.
        if (Array.isArray(group.use) && group.use.length > 0) {
            return { ...group, proxies: deduped };
        }

        const filtered = deduped.filter(x => validNames.has(normalize(x)));
        return { ...group, proxies: filtered };
    });
}
