/**
 * SENTINEL Node.js Threat Intelligence Collector
 * ==============================================
 * Collects IOCs from multiple threat feeds using STIX/TAXII 2.1 protocol.
 * Supports AlienVault OTX, ThreatFox, URLhaus, and custom STIX feeds.
 *
 * MITRE ATT&CK: TA0043 (Reconnaissance), TA0011 (C2)
 * Standards: STIX 2.1 (OASIS), TAXII 2.1 (OASIS)
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');

// ============================================================
// STIX 2.1 Object Types
// ============================================================

const STIX_TYPES = {
    INDICATOR: 'indicator',
    ATTACK_PATTERN: 'attack-pattern',
    MALWARE: 'malware',
    THREAT_ACTOR: 'threat-actor',
    CAMPAIGN: 'campaign',
    RELATIONSHIP: 'relationship',
    OBSERVED_DATA: 'observed-data',
    IDENTITY: 'identity',
    REPORT: 'report',
};

// ============================================================
// TAXII 2.1 Client
// ============================================================

class TAXIIClient extends EventEmitter {
    constructor(baseUrl, apiKey, options = {}) {
        super();
        this.baseUrl = baseUrl.replace(/\/+$/, '');
        this.apiKey = apiKey;
        this.collections = [];
        this.pollInterval = options.pollInterval || 300000; // 5 min default
    }

    /**
     * TAXII 2.1 Discovery — discover API endpoints and supported features
     * @returns {Promise<Object>} Discovery resource
     */
    async discover() {
        return this._request('GET', '/taxii2/');
    }

    /**
     * TAXII 2.1 Get Collections — list all available collections
     * @returns {Promise<Array>} List of collections
     */
    async getCollections() {
        const result = await this._request('GET', '/taxii2/collections/');
        this.collections = result.collections || [];
        this.emit('collections_loaded', this.collections);
        return this.collections;
    }

    /**
     * TAXII 2.1 Poll Collection — get objects from a collection
     * @param {string} collectionId — Collection ID to poll
     * @param {Object} filters — Optional filters (added_after, match)
     * @returns {Promise<Object>} Bundle with STIX objects
     */
    async pollCollection(collectionId, filters = {}) {
        let url = `/taxii2/collections/${collectionId}/objects/`;
        const params = [];
        if (filters.addedAfter) params.push(`added_after=${filters.addedAfter}`);
        if (filters.match) params.push(`match[type]=${filters.match}`);
        if (params.length) url += '?' + params.join('&');

        const result = await this._request('GET', url);
        this.emit('poll_complete', collectionId, result);
        return result;
    }

    /**
     * TAXII 2.1 Add Objects — add objects to a collection
     * @param {string} collectionId — Collection ID
     * @param {Object} bundle — STIX 2.1 bundle
     * @returns {Promise<Object>}
     */
    async addObjects(collectionId, bundle) {
        return this._request('POST', `/taxii2/collections/${collectionId}/objects/`, bundle);
    }

    /**
     * Start polling collections on an interval
     * @param {string} since — ISO timestamp for initial poll
     */
    startPolling(since) {
        console.log(`[TAXII] Starting polling every ${this.pollInterval / 1000}s`);

        const poll = async () => {
            for (const collection of this.collections) {
                try {
                    const bundle = await this.pollCollection(collection.id, {
                        addedAfter: since || new Date(Date.now() - 86400000).toISOString()
                    });
                    this.emit('iocs_received', bundle);
                } catch (err) {
                    console.error(`[TAXII] Poll failed for ${collection.id}:`, err.message);
                }
            }
        };

        // Poll immediately, then on interval
        poll();
        setInterval(poll, this.pollInterval);
    }

    async _request(method, path, body = null) {
        return new Promise((resolve, reject) => {
            const url = new URL(this.baseUrl + path);
            const options = {
                hostname: url.hostname,
                port: url.port || 443,
                path: url.pathname + url.search,
                method,
                headers: {
                    'Accept': 'application/taxii+json;version=2.1',
                    'Content-Type': 'application/taxii+json;version=2.1',
                    ...(this.apiKey ? { 'Authorization': `Bearer ${this.apiKey}` } : {}),
                },
                timeout: 30000,
            };

            const req = (url.protocol === 'https:' ? https : http).request(options, (res) => {
                let data = '';
                res.on('data', chunk => data += chunk);
                res.on('end', () => {
                    try {
                        resolve(JSON.parse(data));
                    } catch (e) {
                        reject(new Error(`Failed to parse response: ${data.slice(0, 200)}`));
                    }
                });
            });

            req.on('error', reject);
            req.on('timeout', () => { req.destroy(); reject(new Error('Request timeout')); });

            if (body) req.write(JSON.stringify(body));
            req.end();
        });
    }
}

// ============================================================
// Threat Intelligence Collector
// ============================================================

class ThreatIntelCollector extends EventEmitter {
    constructor(storagePath = './data/iocs') {
        super();
        this.feeds = [];
        this.iocs = new Map(); // key: ioc_type+value, value: IOC entry
        this.taxiiClients = [];
        this.storagePath = storagePath;

        // Ensure storage directory exists
        if (!fs.existsSync(storagePath)) {
            fs.mkdirSync(storagePath, { recursive: true });
        }
    }

    /**
     * Register a threat feed
     */
    addFeed(name, url, apiKey = null, format = 'stix') {
        this.feeds.push({ name, url, apiKey, format });
        return this;
    }

    /**
     * Register a TAXII 2.1 server
     */
    addTAXIIServer(name, url, apiKey, collectionIds = []) {
        const client = new TAXIIClient(url, apiKey);
        client.on('iocs_received', (bundle) => this.processSTIXBundle(bundle, name));
        client.on('collections_loaded', (collections) => {
            console.log(`[TAXII] ${name}: ${collections.length} collections available`);
        });
        this.taxiiClients.push({ name, client, collectionIds });
        return this;
    }

    /**
     * Initialize all feeds and start collection
     */
    async initialize() {
        console.log('╔═══════════════════════════════════════════╗');
        console.log('║   SENTINEL Threat Intel Collector v1.0.0 ║');
        console.log('║   STIX/TAXII 2.1 • Darkweb • IOC Feeds   ║');
        console.log('╚═══════════════════════════════════════════╝');

        // Default feeds
        this.addFeed('AlienVault OTX', 'https://otx.alienvault.com/api/v1/indicators/');
        this.addFeed('URLhaus', 'https://urlhaus.abuse.ch/downloads/text/');
        this.addFeed('ThreatFox', 'https://threatfox.abuse.ch/export/json/iocs/');

        // Initialize TAXII clients
        for (const { name, client, collectionIds } of this.taxiiClients) {
            try {
                await client.discover();
                const collections = await client.getCollections();
                if (collectionIds.length === 0) {
                    // Auto-poll all collections
                    client.collections = collections;
                } else {
                    client.collections = collections.filter(c => collectionIds.includes(c.id));
                }
                client.startPolling(new Date().toISOString());
                console.log(`[TAXII] ✅ ${name} connected with ${client.collections.length} collections`);
            } catch (err) {
                console.error(`[TAXII] ❌ ${name} connection failed:`, err.message);
            }
        }

        console.log(`[COLLECTOR] Initialized with ${this.feeds.length} feeds and ${this.taxiiClients.length} TAXII servers`);
        return this;
    }

    /**
     * Process a STIX 2.1 Bundle — extract IOCs from STIX objects
     * @param {Object} bundle — STIX 2.1 Bundle
     * @param {string} sourceName — Feed name for attribution
     */
    processSTIXBundle(bundle, sourceName) {
        if (!bundle || !bundle.objects) {
            console.warn(`[STIX] Empty bundle from ${sourceName}`);
            return;
        }

        const extracted = [];

        for (const obj of bundle.objects) {
            if (obj.type === STIX_TYPES.INDICATOR && obj.pattern) {
                const iocs = this._extractIndicatorsFromPattern(obj.pattern);
                for (const ioc of iocs) {
                    extracted.push({
                        type: ioc.type,
                        value: ioc.value,
                        confidence: obj.confidence || 50,
                        severity: this._severityFromConfidence(obj.confidence || 50),
                        source: sourceName || obj.created_by_ref,
                        stix_id: obj.id,
                        first_seen: obj.created,
                        last_seen: obj.modified,
                        mitre_technique: obj.kill_chain_phases?.[0]?.phase_name || '',
                        description: obj.description || obj.name || '',
                    });
                }
            }

            if (obj.type === STIX_TYPES.MALWARE) {
                extracted.push({
                    type: 'malware',
                    value: obj.name,
                    confidence: 80,
                    severity: 'high',
                    source: sourceName,
                    stix_id: obj.id,
                    first_seen: obj.created,
                    description: obj.description || obj.name,
                });
            }
        }

        // Store extracted IOCs
        for (const ioc of extracted) {
            const key = `${ioc.type}:${ioc.value}`;
            if (!this.iocs.has(key) || this.iocs.get(key).confidence < ioc.confidence) {
                this.iocs.set(key, { ...ioc, added_at: new Date().toISOString() });
            }
        }

        this.emit('iocs_updated', extracted, sourceName);
        console.log(`[STIX] ${sourceName}: Extracted ${extracted.length} IOCs from ${bundle.objects.length} objects`);
    }

    /**
     * Export all IOCs as STIX 2.1 Bundle
     * @returns {Object} STIX 2.1 Bundle
     */
    exportSTIXBundle() {
        const objects = [];
        for (const [key, ioc] of this.iocs) {
            const [type, value] = key.split(':');
            const pattern = this._createSTIXPattern(type, value);

            objects.push({
                type: 'indicator',
                spec_version: '2.1',
                id: `indicator--${this._hash(key).slice(0, 32)}`,
                created: ioc.first_seen || new Date().toISOString(),
                modified: ioc.last_seen || new Date().toISOString(),
                name: `${type}: ${value}`,
                description: ioc.description || `IOC from ${ioc.source}`,
                pattern,
                pattern_type: 'stix',
                valid_from: ioc.first_seen || new Date().toISOString(),
                confidence: ioc.confidence,
                indicator_types: ['malicious-activity'],
            });
        }

        return {
            type: 'bundle',
            id: `bundle--${this._hash(Date.now().toString()).slice(0, 32)}`,
            spec_version: '2.1',
            objects,
        };
    }

    /**
     * Get IOC statistics
     */
    getStats() {
        const byType = {};
        for (const [key, ioc] of this.iocs) {
            const type = ioc.type || 'unknown';
            byType[type] = (byType[type] || 0) + 1;
        }
        return {
            total_iocs: this.iocs.size,
            by_type: byType,
            taxii_clients: this.taxiiClients.length,
            feeds_count: this.feeds.length,
        };
    }

    _extractIndicatorsFromPattern(pattern) {
        const iocs = [];
        // Parse STIX pattern: [file:hashes.MD5 = 'abc123'] OR [ipv4-addr:value = '1.2.3.4']
        const indicatorPatterns = [
            { type: 'ip', regex: /ipv4-addr:value\s*=\s*'([^']+)'/g },
            { type: 'domain', regex: /domain-name:value\s*=\s*'([^']+)'/g },
            { type: 'url', regex: /url:value\s*=\s*'([^']+)'/g },
            { type: 'hash', regex: /file:hashes\.MD5\s*=\s*'([^']+)'/g },
            { type: 'hash', regex: /file:hashes\.SHA-256\s*=\s*'([^']+)'/g },
            { type: 'email', regex: /email-addr:value\s*=\s*'([^']+)'/g },
        ];

        for (const { type, regex } of indicatorPatterns) {
            let match;
            while ((match = regex.exec(pattern)) !== null) {
                iocs.push({ type, value: match[1] });
            }
        }
        return iocs;
    }

    _severityFromConfidence(confidence) {
        if (confidence >= 80) return 'critical';
        if (confidence >= 60) return 'high';
        if (confidence >= 40) return 'medium';
        return 'low';
    }

    _createSTIXPattern(type, value) {
        const typeMapping = {
            'ip': `[ipv4-addr:value = '${value}']`,
            'domain': `[domain-name:value = '${value}']`,
            'url': `[url:value = '${value}']`,
            'hash': `[file:hashes.SHA-256 = '${value}']`,
            'email': `[email-addr:value = '${value}']`,
        };
        return typeMapping[type] || `[x-sentinel:ioc = '${value}']`;
    }

    _hash(str) {
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            const char = str.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash;
        }
        return Math.abs(hash).toString(16);
    }
}

// ============================================================
// Main — Start Collector
// ============================================================

const collector = new ThreatIntelCollector();

collector.on('iocs_updated', (iocs, source) => {
    console.log(`[EVENT] ${iocs.length} new IOCs from ${source}`);
    console.log(`[STATUS] Total IOCs in database: ${collector.getStats().total_iocs}`);
});

// Initialize and start
collector.initialize().then(() => {
    console.log('[COLLECTOR] Ready. Press Ctrl+C to stop.');

    // Export STIX bundle every hour
    setInterval(() => {
        const bundle = collector.exportSTIXBundle();
        const filepath = path.join('./data/iocs', `sentinel-iocs-${new Date().toISOString().slice(0, 10)}.json`);
        fs.writeFileSync(filepath, JSON.stringify(bundle, null, 2));
        console.log(`[STIX] Bundle exported: ${filepath} (${bundle.objects.length} indicators)`);
    }, 3600000);
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\n[COLLECTOR] Shutting down...');
    const finalBundle = collector.exportSTIXBundle();
    fs.writeFileSync('./data/iocs/sentinel-iocs-latest.json', JSON.stringify(finalBundle, null, 2));
    console.log(`[STIX] Final bundle saved: ${finalBundle.objects.length} indicators`);
    process.exit(0);
});
