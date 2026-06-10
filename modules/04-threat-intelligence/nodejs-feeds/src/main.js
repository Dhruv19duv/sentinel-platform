/**
 * SENTINEL Threat Intelligence Feed Collector
 * ==============================================
 * Collects IOCs from multiple open-source threat intelligence feeds.
 *
 * Feeds:
 *   - AlienVault OTX (Open Threat Exchange)
 *   - Abuse.ch ThreatFox (malware IOCs)
 *   - STIX/TAXII 2.1 standard feeds
 *
 * Usage:
 *   npm start                    # Run with default feeds
 *   STIX_FEED_URLS=url1,url2 npm start  # Custom STIX feeds
 */

const axios = require('axios');
const fs = require('fs').promises;
const path = require('path');
const { v4: uuidv4 } = require('uuid');

// Configuration
const POLL_INTERVAL_MINUTES = parseInt(process.env.POLL_INTERVAL_MINUTES || '60', 10);
const STIX_FEED_URLS = (process.env.STIX_FEED_URLS || 'https://otx.alienvault.com,https://threatfox.abuse.ch')
  .split(',').map(s => s.trim());

class IOC {
  constructor(type, value, confidence, malware, feed, source) {
    this.id = uuidv4();
    this.type = type;        // ip, domain, url, hash, email
    this.value = value;
    this.confidence = confidence;  // 0.0 - 1.0
    this.malware = malware || 'unknown';
    this.feed = feed;
    this.source = source;
    this.timestamp = new Date().toISOString();
    this.tlp = 'white';      // Traffic Light Protocol
  }
}

class ThreatIntelCollector {
  constructor() {
    this.iocs = [];
    this.feeds = STIX_FEED_URLS;
    this.totalCollected = 0;
    this.collectionCount = 0;
  }

  async collectAlienVault() {
    try {
      const resp = await axios.get('https://otx.alienvault.com/api/v1/indicators/export', {
        timeout: 30000,
        params: { limit: 100, type: 'all' }
      });
      const pulses = resp.data?.results || [];
      for (const pulse of pulses) {
        for (const indicator of (pulse.indicators || [])) {
          this.iocs.push(new IOC(
            indicator.type?.toLowerCase() || 'unknown',
            indicator.indicator,
            indicator.confidence || 0.5,
            pulse.name || 'unknown',
            'AlienVault OTX',
            pulse.author?.username || 'unknown'
          ));
        }
      }
      console.log(`  ✓ AlienVault OTX: ${(resp.data?.results || []).length} pulses`);
    } catch (err) {
      console.warn(`  ✗ AlienVault OTX failed: ${err.message}`);
    }
  }

  async collectThreatFox() {
    try {
      const resp = await axios.post('https://threatfox-api.abuse.ch/api/v1/', {
        query: 'get_recent_iocs',
        limit: 100
      }, { timeout: 30000 });
      const data = resp.data?.data || [];
      for (const ioc of data) {
        this.iocs.push(new IOC(
          ioc.ioc_type?.toLowerCase() || 'unknown',
          ioc.ioc,
          ioc.confidence_level || 0.8,
          ioc.malware_printable || ioc.malware || 'unknown',
          'Abuse.ch ThreatFox',
          'threatfox-api'
        ));
      }
      console.log(`  ✓ Abuse.ch ThreatFox: ${data.length} IOCs`);
    } catch (err) {
      console.warn(`  ✗ Abuse.ch ThreatFox failed: ${err.message}`);
    }
  }

  async collectSTIXFeed(url) {
    try {
      const resp = await axios.get(url, { timeout: 30000 });
      const objects = resp.data?.objects || [];
      for (const obj of objects) {
        if (obj.type === 'indicator') {
          this.iocs.push(new IOC(
            obj.pattern?.startsWith("[ipv4-addr") ? 'ip' :
            obj.pattern?.startsWith("[domain-name") ? 'domain' : 'unknown',
            obj.name || obj.pattern || 'unknown',
            0.7,
            obj.labels?.[0] || 'unknown',
            `STIX: ${url}`,
            obj.created_by_ref || 'unknown'
          ));
        }
      }
      console.log(`  ✓ ${url}: ${objects.length} objects`);
    } catch (err) {
      console.warn(`  ✗ ${url}: ${err.message}`);
    }
  }

  async collectAll() {
    console.log(`\n[${new Date().toISOString()}] Collecting threat intelligence...`);

    await Promise.all([
      this.collectAlienVault(),
      this.collectThreatFox(),
      ...this.feeds.filter(f => !f.includes('otx') && !f.includes('threatfox'))
        .map(url => this.collectSTIXFeed(url))
    ]);

    this.totalCollected += this.iocs.length;
    this.collectionCount++;

    console.log(`   Collected ${this.iocs.length} IOCs (total: ${this.totalCollected})`);

    // Limit memory
    if (this.iocs.length > 10000) {
      this.iocs = this.iocs.slice(-5000);
    }
  }

  getStats() {
    const types = {};
    const malware = {};
    for (const ioc of this.iocs) {
      types[ioc.type] = (types[ioc.type] || 0) + 1;
      malware[ioc.malware] = (malware[ioc.malware] || 0) + 1;
    }
    return {
      total_iocs: this.iocs.length,
      total_collected: this.totalCollected,
      collection_count: this.collectionCount,
      ioc_types: types,
      top_malware: Object.entries(malware)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([k, v]) => ({ name: k, count: v })),
      feeds: this.feeds,
    };
  }
}

// Main loop
async function main() {
  console.log('🛡️  SENTINEL Threat Intelligence Feed Collector v1.0.0');
  console.log(`   Feeds: ${STIX_FEED_URLS.join(', ')}`);
  console.log(`   Poll interval: ${POLL_INTERVAL_MINUTES} minutes\n`);

  const collector = new ThreatIntelCollector();

  // Immediate first collection
  await collector.collectAll();
  console.log('\n   Initial collection complete.');
  console.log(`   Stats: ${JSON.stringify(collector.getStats(), null, 2)}\n`);

  // Periodic collection
  setInterval(async () => {
    await collector.collectAll();
  }, POLL_INTERVAL_MINUTES * 60 * 1000);

  // HTTP server for API access
  const http = require('http');
  const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Access-Control-Allow-Origin', '*');

    if (req.url === '/health') {
      res.end(JSON.stringify({ status: 'healthy', service: 'threat-intel', version: '1.0.0' }));
    } else if (req.url === '/api/v1/threat/stats') {
      res.end(JSON.stringify(collector.getStats()));
    } else if (req.url === '/api/v1/threat/iocs') {
      res.end(JSON.stringify({ total: collector.iocs.length, iocs: collector.iocs.slice(0, 100) }));
    } else {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not found' }));
    }
  });

  const port = process.env.PORT || 8080;
  server.listen(port, () => {
    console.log(`   API server on :${port}`);
    console.log(`   Endpoints: /health, /api/v1/threat/stats, /api/v1/threat/iocs\n`);
  });
}

main().catch(console.error);
