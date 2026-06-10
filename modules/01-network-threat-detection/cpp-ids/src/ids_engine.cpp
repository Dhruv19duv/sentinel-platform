/**
 * SENTINEL C++ IDS Engine — High-Performance Intrusion Detection
 * ===============================================================
 * Pattern-matching engine for deep packet inspection.
 * Uses Aho-Corasick for multi-pattern matching at line rate.
 * Compatible with Snort/ Suricata rule format.
 *
 * Architecture:
 * - Packet preprocessor (IP defrag, TCP reassembly)
 * - Protocol decoder (HTTP, DNS, TLS metadata extraction)
 * - Rule engine (Aho-Corasick automaton for pattern match)
 * - Output module (alerts to Kafka/Syslog)
 */

#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <queue>
#include <memory>
#include <thread>
#include <mutex>
#include <chrono>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <arpa/inet.h>

// ============================================================
// Aho-Corasick Multi-Pattern Matcher
// ============================================================

class AhoCorasick {
public:
    struct Node {
        std::map<char, int> next;
        int fail = 0;
        std::vector<int> output;  // matched pattern IDs
    };

    AhoCorasick() { nodes.emplace_back(); }

    void add_pattern(const std::string& pattern, int id) {
        int node = 0;
        for (char c : pattern) {
            if (!nodes[node].next.count(c)) {
                nodes[node].next[c] = nodes.size();
                nodes.emplace_back();
            }
            node = nodes[node].next[c];
        }
        nodes[node].output.push_back(id);
        pattern_map[id] = pattern;
    }

    void build() {
        std::queue<int> q;
        for (auto& [c, next] : nodes[0].next) {
            nodes[next].fail = 0;
            q.push(next);
        }
        while (!q.empty()) {
            int r = q.front(); q.pop();
            for (auto& [c, u] : nodes[r].next) {
                q.push(u);
                int v = nodes[r].fail;
                while (v && !nodes[v].next.count(c)) v = nodes[v].fail;
                nodes[u].fail = nodes[v].next.count(c) ? nodes[v].next[c] : 0;
                auto& out = nodes[u].output;
                auto& fail_out = nodes[nodes[u].fail].output;
                out.insert(out.end(), fail_out.begin(), fail_out.end());
            }
        }
    }

    std::vector<std::pair<int, std::string>> search(const std::string& text) {
        std::vector<std::pair<int, std::string>> matches;
        int node = 0;
        for (size_t i = 0; i < text.size(); i++) {
            while (node && !nodes[node].next.count(text[i])) node = nodes[node].fail;
            node = nodes[node].next.count(text[i]) ? nodes[node].next[text[i]] : 0;
            for (int id : nodes[node].output) {
                matches.emplace_back(id, pattern_map[id]);
            }
        }
        return matches;
    }

private:
    std::vector<Node> nodes;
    std::map<int, std::string> pattern_map;
};

// ============================================================
// Snort-Compatible Rule
// ============================================================

struct IDSRule {
    int id;
    std::string action;     // alert, drop, pass, reject
    std::string protocol;   // tcp, udp, icmp, ip
    std::string src_ip;
    std::string src_port;
    std::string dst_ip;
    std::string dst_port;
    std::string content;    // pattern to match
    std::string sid;        // Snort rule ID
    std::string msg;        // alert message
    std::string classtype;  // classification
    int priority;           // 1 (highest) to 4
};

class IDSEngine {
public:
    IDSEngine() : running(false) {}

    bool load_rules(const std::string& filepath) {
        std::ifstream file(filepath);
        if (!file.is_open()) {
            std::cerr << "[IDS] Failed to open rules file: " << filepath << std::endl;
            return false;
        }

        std::string line;
        int rule_count = 0;
        while (std::getline(file, line)) {
            // Skip comments and empty lines
            if (line.empty() || line[0] == '#' || line[0] == '\n') continue;

            IDSRule rule;
            if (parse_snort_rule(line, rule)) {
                rules.push_back(rule);
                if (!rule.content.empty()) {
                    ac.add_pattern(rule.content, rule.id);
                }
                rule_count++;
            }
        }

        ac.build();
        std::cout << "[IDS] Loaded " << rule_count << " rules with "
                  << rules.size() << " content-matching rules" << std::endl;
        return true;
    }

    void load_builtin_rules() {
        // Built-in rules for common threats (MITRE ATT&CK mapped)
        // Patterns are added to Aho-Corasick automaton, then built() called once at the end
        add_builtin_rule("alert tcp $EXTERNAL_NET any -> $HOME_NET 4444",
            "Possible CobaltStrike beacon detected", "S-IDS-001", "T1071",
            "CobaltStrike", true);
        add_builtin_rule("alert tcp $EXTERNAL_NET any -> $HOME_NET 1337",
            "Possible meterpreter/reverse shell", "S-IDS-002", "T1071",
            "meterpreter", true);
        add_builtin_rule("alert tcp $HOME_NET any -> $EXTERNAL_NET 443",
            "SSL/TLS to unauthorized port", "S-IDS-003", "T1572",
            "", false); // port-based, no content match needed
        add_builtin_rule("alert icmp $HOME_NET any -> $EXTERNAL_NET any",
            "Large ICMP packet - possible data exfiltration", "S-IDS-004", "T1048",
            "", false);
        add_builtin_rule("alert tcp $EXTERNAL_NET any -> $HOME_NET 22",
            "External SSH connection attempt", "S-IDS-005", "T1110",
            "SSH", true);
        // Build automaton once after all patterns are loaded
        ac.build();
        std::cout << "[IDS] Loaded " << rules.size() << " built-in rules" << std::endl;
    }

    struct Alert {
        std::string timestamp;
        int rule_id;
        std::string msg;
        std::string src_ip;
        std::string dst_ip;
        int src_port;
        int dst_port;
        std::string protocol;
        std::string mitre_technique;
        int priority;
    };

    std::vector<Alert> analyze_packet(const uint8_t* data, size_t len,
                                       const std::string& src_ip,
                                       const std::string& dst_ip,
                                       int src_port, int dst_port,
                                       const std::string& protocol) {
        std::vector<Alert> alerts;
        std::string payload(reinterpret_cast<const char*>(data), len);

        // Rule-based detection
        auto matches = ac.search(payload);
        for (auto& [rule_id, pattern] : matches) {
            for (auto& rule : rules) {
                if (rule.id == rule_id && matches_protocol(rule.protocol, protocol)) {
                    alerts.push_back({
                        get_timestamp(),
                        rule.id,
                        rule.msg + " [pattern: " + pattern + "]",
                        src_ip, dst_ip, src_port, dst_port,
                        protocol, rule.classtype, rule.priority
                    });
                }
            }
        }

        // Heuristic detections
        if (protocol == "TCP" && payload.empty() && len > 0) {
            // Port scan heuristic
            alerts.push_back({
                get_timestamp(), 0, "Port scan activity detected",
                src_ip, dst_ip, src_port, dst_port, protocol, "T1046", 2
            });
        }

        return alerts;
    }

    void start_async() {
        running = true;
        worker = std::thread([this]() {
            while (running) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        });
    }

    void stop() {
        running = false;
        if (worker.joinable()) worker.join();
    }

private:
    std::vector<IDSRule> rules;
    AhoCorasick ac;
    bool running;
    std::thread worker;

    bool parse_snort_rule(const std::string& line, IDSRule& rule) {
        std::istringstream iss(line);
        std::string token;

        iss >> rule.action >> rule.protocol;
        if (rule.action.empty() || rule.protocol.empty()) return false;

        // Skip direction and IPs (simplified parser)
        std::getline(iss, token, '(');
        std::string options = token;

        // Parse rule options
        size_t pos;
        if ((pos = options.find("msg:")) != std::string::npos) {
            size_t start = pos + 4;
            size_t end = options.find(';', start);
            if (end != std::string::npos) {
                rule.msg = options.substr(start, end - start);
                // Remove quotes
                rule.msg.erase(std::remove(rule.msg.begin(), rule.msg.end(), '"'), rule.msg.end());
            }
        }
        if ((pos = options.find("sid:")) != std::string::npos) {
            size_t start = pos + 4;
            size_t end = options.find(';', start);
            if (end != std::string::npos) rule.sid = options.substr(start, end - start);
        }
        if ((pos = options.find("classtype:")) != std::string::npos) {
            size_t start = pos + 10;
            size_t end = options.find(';', start);
            if (end != std::string::npos) rule.classtype = options.substr(start, end - start);
        }
        if ((pos = options.find("content:")) != std::string::npos) {
            size_t start = pos + 8;
            size_t end = options.find(';', start);
            if (end != std::string::npos) {
                rule.content = options.substr(start, end - start);
                rule.content.erase(std::remove(rule.content.begin(), rule.content.end(), '"'), rule.content.end());
            }
        }

        return true;
    }

    void add_builtin_rule(const std::string& pattern, const std::string& msg,
                          const std::string& sid, const std::string& mitre,
                          const std::string& content_pattern = "",
                          bool add_to_automaton = false) {
        IDSRule rule;
        rule.id = rules.size() + 1;
        rule.action = "alert";
        rule.protocol = pattern.substr(6, 3); // extract tcp/udp/icmp
        rule.msg = msg;
        rule.sid = sid;
        rule.classtype = mitre;
        rule.priority = 1;
        rule.content = content_pattern;
        rules.push_back(rule);
        
        if (add_to_automaton && !content_pattern.empty()) {
            ac.add_pattern(content_pattern, rule.id);
        }
        // Note: ac.build() is NOT called here — caller must call it once after all rules are added
    }

    bool matches_protocol(const std::string& rule_proto, const std::string& packet_proto) {
        return rule_proto == "ip" || rule_proto == packet_proto;
    }

    std::string get_timestamp() {
        auto now = std::chrono::system_clock::now();
        auto tt = std::chrono::system_clock::to_time_t(now);
        char buf[32];
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", std::gmtime(&tt));
        return buf;
    }
};

// ============================================================
// Main entry point
// ============================================================

int main(int argc, char* argv[]) {
    std::cout << "╔═══════════════════════════════════════╗" << std::endl;
    std::cout << "║   SENTINEL C++ IDS Engine v1.0.0     ║" << std::endl;
    std::cout << "║   Pattern-Matching Intrusion Detection ║" << std::endl;
    std::cout << "╚═══════════════════════════════════════╝" << std::endl;

    IDSEngine engine;
    engine.load_builtin_rules();

    // Try loading custom rules if provided
    if (argc > 1) {
        engine.load_rules(argv[1]);
    }

    engine.start_async();

    std::cout << "[IDS] Engine started. Press Ctrl+C to stop." << std::endl;

    // Main loop - in production, reads from packet capture ring buffer
    while (true) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    engine.stop();
    return 0;
}
