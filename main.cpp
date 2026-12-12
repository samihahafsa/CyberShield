//  CyberShield - Virtual City Network Security Simulator

#include <iostream>
#include <iomanip>
#include <sstream>
#include <fstream>
#include <string>
#include <vector>
#include <queue>
#include <unordered_map>
#include <algorithm>
#include <random>
#include <ctime>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <functional>
#include <cstdlib>
#include <cstdint>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#endif
// ============================================================
//  ANSI COLOR PALETTE
// ============================================================
namespace Color
{
const std::string RESET   = "\033[0m";
const std::string BOLD    = "\033[1m";
const std::string DIM     = "\033[2m";
const std::string RED     = "\033[31m";
const std::string GREEN   = "\033[32m";
const std::string YELLOW  = "\033[33m";
const std::string BLUE    = "\033[34m";
const std::string MAGENTA = "\033[35m";
const std::string CYAN    = "\033[36m";
const std::string WHITE   = "\033[37m";
const std::string BG_RED  = "\033[41m";
const std::string BG_YEL  = "\033[43m";
}

// ============================================================
//  UTILITIES
// ============================================================
class Utils
{
public:
    static void divider(char c = '-', int len = 78,
                        const std::string& col = Color::CYAN)
    {
        std::cout << col;
        for (int i = 0; i < len; ++i) std::cout << c;
        std::cout << Color::RESET << "\n";
    }

    static void banner(const std::string& title)
    {
        int width = 76; // Inner width of the box
        int margin = 10; // Pushes the box slightly to the right

        // Top border
        // Top border
        std::cout << std::string(margin, ' ') << Color::CYAN << "\u2554";
        for (int i = 0; i < width; ++i)
            std::cout << "\u2550";
        std::cout << "\u2557\n" << Color::RESET;

// Empty padding line
        std::cout << std::string(margin, ' ') << Color::CYAN << "\u2551" << Color::RESET;
        for (int i = 0; i < width; ++i)
            std::cout << " ";
        std::cout << Color::CYAN << "\u2551\n" << Color::RESET;

// Centered title
        int titleWidth = static_cast<int>(title.size());
        int pad = (width - titleWidth) / 2;
        if (pad < 0) pad = 0;

        int rem = width - pad - titleWidth;
        if (rem < 0) rem = 0;

        std::cout << std::string(margin, ' ') << Color::CYAN << "\u2551" << Color::RESET;
        std::cout << std::string(pad, ' ');
        std::cout << Color::BOLD << Color::WHITE << title << Color::RESET;
        std::cout << std::string(rem, ' ');
        std::cout << Color::CYAN << "\u2551\n" << Color::RESET;

// Empty padding line
        std::cout << std::string(margin, ' ') << Color::CYAN << "\u2551" << Color::RESET;
        for (int i = 0; i < width; ++i)
            std::cout << " ";
        std::cout << Color::CYAN << "\u2551\n" << Color::RESET;

// Bottom border
        std::cout << std::string(margin, ' ') << Color::CYAN << "\u255A";
        for (int i = 0; i < width; ++i)
            std::cout << "\u2550";
        std::cout << "\u255D\n\n" << Color::RESET;
    }
    static void section(const std::string& title)
    {
        std::cout << "\n" << Color::BOLD << Color::BLUE
                  << ">> " << title << Color::RESET << "\n";
        divider('-', 92, Color::BLUE);
    }

    static void info(const std::string& m)
    {
        std::cout << Color::CYAN << "[i] " << Color::RESET << m << "\n";
    }
    static void ok(const std::string& m)
    {
        std::cout << Color::GREEN << "[+] " << Color::RESET << m << "\n";
    }
    static void warn(const std::string& m)
    {
        std::cout << Color::YELLOW << "[!] " << Color::RESET << m << "\n";
    }
    static void err(const std::string& m)
    {
        std::cout << Color::RED << "[x] " << Color::RESET << m << "\n";
    }

    static std::string timestamp()
    {
        std::time_t t = std::time(nullptr);
        char buf[32];
        std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S",
                      std::localtime(&t));
        return std::string(buf);
    }

    static std::string sevTag(const std::string& sev)
    {
        if (sev == "CRITICAL") return Color::BG_RED + Color::WHITE + Color::BOLD + " CRITICAL " + Color::RESET;
        if (sev == "HIGH")     return Color::RED     + Color::BOLD + "   HIGH   " + Color::RESET;
        if (sev == "MEDIUM")   return Color::YELLOW  + Color::BOLD + "  MEDIUM  " + Color::RESET;
        return Color::GREEN + "   LOW    " + Color::RESET;
    }

    static int readInt(const std::string& prompt, int lo, int hi)
    {
        while (true)
        {
            std::cout << Color::CYAN << prompt << Color::RESET;
            std::string line;
            if (!std::getline(std::cin, line))
            {
                std::cout << "\n";
                std::exit(0);
            }
            size_t b = line.find_first_not_of(" \t");
            size_t e = line.find_last_not_of(" \t");
            if (b == std::string::npos)
            {
                err("Empty input.");
                continue;
            }
            line = line.substr(b, e - b + 1);
            try
            {
                size_t pos = 0;
                int v = std::stoi(line, &pos);
                if (pos != line.size()) throw std::runtime_error("bad");
                if (v < lo || v > hi)
                {
                    err("Out of range [" + std::to_string(lo) + ", " + std::to_string(hi) + "]");
                    continue;
                }
                return v;
            }
            catch (...)
            {
                err("Invalid integer. Try again.");
            }
        }
    }

    static void pause()
    {
        std::cout << Color::DIM << "\n  Press ENTER to continue..." << Color::RESET;
        std::string dummy;
        std::getline(std::cin, dummy);
    }

    static void clear()
    {
#ifdef _WIN32
        system("cls");
#else
        system("clear");
#endif
    }
};

// ============================================================
//  NODE
// ============================================================
enum class NodeType { WORKSTATION, SERVER, DATABASE, ROUTER, FIREWALL };
enum class NodeStatus { NORMAL, INFECTED, ISOLATED, RECOVERED, COMPROMISED };

inline std::string typeStr(NodeType t)
{
    switch (t)
    {
    case NodeType::WORKSTATION:
        return "Workstation";
    case NodeType::SERVER:
        return "Server";
    case NodeType::DATABASE:
        return "DatabaseServer";
    case NodeType::ROUTER:
        return "Router";
    case NodeType::FIREWALL:
        return "Firewall";
    }
    return "Unknown";
}
inline std::string statusStr(NodeStatus s)
{
    switch (s)
    {
    case NodeStatus::NORMAL:
        return "NORMAL";
    case NodeStatus::INFECTED:
        return "INFECTED";
    case NodeStatus::ISOLATED:
        return "ISOLATED";
    case NodeStatus::RECOVERED:
        return "RECOVERED";
    case NodeStatus::COMPROMISED:
        return "COMPROMISED";
    }
    return "?";
}
inline std::string statusColor(NodeStatus s)
{
    switch (s)
    {
    case NodeStatus::NORMAL:
        return Color::GREEN;
    case NodeStatus::INFECTED:
        return Color::RED;
    case NodeStatus::ISOLATED:
        return Color::YELLOW;
    case NodeStatus::RECOVERED:
        return Color::CYAN;
    case NodeStatus::COMPROMISED:
        return Color::MAGENTA;
    }
    return Color::RESET;
}

class Node
{
public:
    int         id;
    std::string name;
    std::string ip;
    NodeType    type;
    NodeStatus  status;

    double normalCpu,   currentCpu;
    double normalTraffic, currentTraffic;
    int    normalConns, currentConns;

    bool   rateLimited   = false;
    bool   firewalled    = false;
    int    firewallRules = 0;

    Node(int id, std::string name, std::string ip, NodeType type)
        : id(id), name(std::move(name)), ip(std::move(ip)), type(type),
          status(NodeStatus::NORMAL)
    {
        normalCpu     = 15.0 + (id * 7  % 30);
        normalTraffic = 80.0 + (id * 13 % 180);
        normalConns   = 8    + (id * 3  % 35);
        currentCpu    = normalCpu;
        currentTraffic= normalTraffic;
        currentConns  = normalConns;
    }

    void resetMeasurements()
    {
        currentCpu     = normalCpu;
        currentTraffic = normalTraffic;
        currentConns   = normalConns;
    }
    void resetDefenses()
    {
        rateLimited = false;
        firewalled  = false;
        firewallRules = 0;
    }
};

// ============================================================
//  GRAPH
// ============================================================
struct Edge
{
    int to;
    double latency;
};

class Graph
{
public:
    std::vector<Node> nodes;
    std::unordered_map<int, std::vector<Edge>> adj;
    std::unordered_map<int, std::vector<Edge>> base;

    int addNode(const std::string& name, const std::string& ip, NodeType t)
    {
        int id = (int)nodes.size();
        nodes.emplace_back(id, name, ip, t);
        adj[id]  = {};
        base[id] = {};
        return id;
    }

    void addEdge(int u, int v, double latency)
    {
        base[u].push_back({v, latency});
        base[v].push_back({u, latency});
        rebuildLiveAdj();
    }

    Node&       node(int i)
    {
        return nodes[i];
    }
    const Node& node(int i) const
    {
        return nodes[i];
    }
    int         size()      const
    {
        return (int)nodes.size();
    }

    void rebuildLiveAdj()
    {
        adj.clear();
        for (auto& kv : base) adj[kv.first] = {};
        for (auto& kv : base)
        {
            int u = kv.first;
            if (nodes[u].status == NodeStatus::ISOLATED) continue;
            for (auto& e : kv.second)
            {
                if (nodes[e.to].status == NodeStatus::ISOLATED) continue;
                adj[u].push_back(e);
            }
        }
    }

    // BFS reachable
    std::vector<int> bfs(int start) const
    {
        std::vector<int> out;
        if (nodes[start].status == NodeStatus::ISOLATED) return out;
        std::vector<bool> vis(nodes.size(), false);
        std::queue<int> q;
        q.push(start);
        vis[start] = true;
        while (!q.empty())
        {
            int u = q.front();
            q.pop();
            out.push_back(u);
            auto it = adj.find(u);
            if (it == adj.end()) continue;
            for (auto& e : it->second)
                if (!vis[e.to])
                {
                    vis[e.to] = true;
                    q.push(e.to);
                }
        }
        return out;
    }

    // BFS path (propagation shortest hops)
    std::vector<int> bfsPath(int s, int t) const
    {
        std::vector<int> par(nodes.size(), -1);
        std::vector<bool> vis(nodes.size(), false);
        std::queue<int> q;
        q.push(s);
        vis[s] = true;
        while (!q.empty())
        {
            int u = q.front();
            q.pop();
            if (u == t) break;
            auto it = adj.find(u);
            if (it == adj.end()) continue;
            for (auto& e : it->second)
                if (!vis[e.to])
                {
                    vis[e.to] = true;
                    par[e.to] = u;
                    q.push(e.to);
                }
        }
        if (!vis[t]) return {};
        std::vector<int> path;
        for (int cur = t; cur != -1; cur = par[cur]) path.push_back(cur);
        std::reverse(path.begin(), path.end());
        return path;
    }

    // DFS components
    std::vector<std::vector<int>> dfsComponents() const
    {
        std::vector<std::vector<int>> comps;
        std::vector<bool> vis(nodes.size(), false);
        std::function<void(int, std::vector<int>&)> dfs =
            [&](int u, std::vector<int>& acc)
        {
            vis[u] = true;
            acc.push_back(u);
            auto it = adj.find(u);
            if (it == adj.end()) return;
            for (auto& e : it->second)
                if (!vis[e.to]) dfs(e.to, acc);
        };
        for (int i = 0; i < (int)nodes.size(); ++i)
            if (!vis[i])
            {
                std::vector<int> acc;
                dfs(i, acc);
                comps.push_back(acc);
            }
        return comps;
    }

    // Dijkstra lowest latency
    std::vector<int> dijkstra(int s, int t) const
    {
        const double INF = std::numeric_limits<double>::infinity();
        std::vector<double> dist(nodes.size(), INF);
        std::vector<int>    par(nodes.size(), -1);
        using P = std::pair<double,int>;
        std::priority_queue<P, std::vector<P>, std::greater<P>> pq;
        dist[s] = 0;
        pq.push({0, s});
        while (!pq.empty())
        {
            auto pr = pq.top();
            pq.pop();
            double d = pr.first;
            int u = pr.second;
            if (d > dist[u]) continue;
            auto it = adj.find(u);
            if (it == adj.end()) continue;
            for (auto& e : it->second)
            {
                double nd = d + e.latency;
                if (nd < dist[e.to])
                {
                    dist[e.to] = nd;
                    par[e.to] = u;
                    pq.push({nd, e.to});
                }
            }
        }
        if (dist[t] == INF) return {};
        std::vector<int> path;
        for (int cur = t; cur != -1; cur = par[cur]) path.push_back(cur);
        std::reverse(path.begin(), path.end());
        return path;
    }

    double pathLatency(const std::vector<int>& p) const
    {
        if (p.size() < 2) return 0.0;
        double total = 0.0;
        for (size_t i = 0; i + 1 < p.size(); ++i)
        {
            auto it = adj.find(p[i]);
            if (it == adj.end()) continue;
            for (auto& e : it->second)
                if (e.to == p[i+1])
                {
                    total += e.latency;
                    break;
                }
        }
        return total;
    }
};

// ============================================================
//  INCIDENT
// ============================================================
enum class IncidentType
{
    PORT_SCAN, BRUTE_FORCE, MALWARE, DATA_EXFIL, DDOS, PRIV_ESCALATION
};

inline std::string incidentStr(IncidentType t)
{
    switch (t)
    {
    case IncidentType::PORT_SCAN:
        return "Port Scan";
    case IncidentType::BRUTE_FORCE:
        return "Brute Force";
    case IncidentType::MALWARE:
        return "Malware";
    case IncidentType::DATA_EXFIL:
        return "Data Exfiltration";
    case IncidentType::DDOS:
        return "DDoS";
    case IncidentType::PRIV_ESCALATION:
        return "Privilege Escalation";
    }
    return "?";
}

struct Incident
{
    int          id;
    int          targetNode;
    IncidentType type;
    int          severityBase;
    std::string  description;
    bool         resolved = false;
    bool         detected = false;
    bool         effectApplied = false;
};

// ============================================================
//  ALERT
// ============================================================
enum class Severity { LOW = 1, MEDIUM = 2, HIGH = 3, CRITICAL = 4 };

inline std::string sevStr(Severity s)
{
    switch (s)
    {
    case Severity::LOW:
        return "LOW";
    case Severity::MEDIUM:
        return "MEDIUM";
    case Severity::HIGH:
        return "HIGH";
    case Severity::CRITICAL:
        return "CRITICAL";
    }
    return "LOW";
}

struct Alert
{
    int      id;
    int      nodeId;
    int      incidentId;
    Severity severity;
    std::string reason;
    std::string time;

    // Max-heap: highest severity first; tie-break by smaller id (FIFO)
    bool operator<(const Alert& o) const
    {
        if ((int)severity != (int)o.severity) return (int)severity < (int)o.severity;
        return id > o.id;
    }
};

// ============================================================
//  AUDIT LOG (TXT + CSV)
// ============================================================
struct LogEntry
{
    std::string ts, cat, detail;
};

class AuditLog
{
    std::vector<LogEntry> entries;
    std::string txtPath, csvPath;
public:
    AuditLog(std::string t, std::string c) : txtPath(std::move(t)), csvPath(std::move(c)) {}

    void record(const std::string& cat, const std::string& detail)
    {
        entries.push_back({Utils::timestamp(), cat, detail});
    }

    void flush()
    {
        std::ofstream t(txtPath, std::ios::out);
        if (!t)
        {
            Utils::err("Cannot write " + txtPath);
            return;
        }
        t << "===== CyberShield Audit Log =====\n";
        for (auto& e : entries)
            t << e.ts << " | " << e.cat << " | " << e.detail << "\n";
        t.close();

        std::ofstream c(csvPath, std::ios::out);
        if (!c)
        {
            Utils::err("Cannot write " + csvPath);
            return;
        }
        c << "timestamp,category,detail\n";
        auto esc = [](const std::string& s)
        {
            std::string o;
            o.reserve(s.size() + 4);
            for (char ch : s)
            {
                if (ch == '"') o += "\"\"";
                else o += ch;
            }
            return o;
        };
        for (auto& e : entries)
            c << "\"" << esc(e.ts) << "\",\"" << esc(e.cat) << "\",\""
              << esc(e.detail) << "\"\n";
        c.close();
    }

    size_t count() const
    {
        return entries.size();
    }
};

// ============================================================
//  DETECTOR
// ============================================================
class Detector
{
public:
    static bool evaluate(const Node& n, std::string& reason, Severity& sev)
    {
        double cpuRatio = n.normalCpu     > 0 ? n.currentCpu     / n.normalCpu     : 1.0;
        double trfRatio = n.normalTraffic > 0 ? n.currentTraffic / n.normalTraffic : 1.0;
        double conRatio = n.normalConns   > 0 ? (double)n.currentConns / n.normalConns : 1.0;

        double peak = std::max({cpuRatio, trfRatio, conRatio});

        if (peak >= 3.0)
        {
            reason = "Extreme anomaly (CPU x" + fmt(cpuRatio) +
                     ", Traffic x" + fmt(trfRatio) +
                     ", Conn x" + fmt(conRatio) + ")";
            sev = Severity::CRITICAL;
            return true;
        }
        if (peak >= 2.0)
        {
            reason = "High anomaly (CPU x" + fmt(cpuRatio) +
                     ", Traffic x" + fmt(trfRatio) +
                     ", Conn x" + fmt(conRatio) + ")";
            sev = Severity::HIGH;
            return true;
        }
        if (peak >= 1.5)
        {
            reason = "Medium anomaly (CPU x" + fmt(cpuRatio) +
                     ", Traffic x" + fmt(trfRatio) +
                     ", Conn x" + fmt(conRatio) + ")";
            sev = Severity::MEDIUM;
            return true;
        }
        if (peak >= 1.25)
        {
            reason = "Minor deviation detected (peak x" + fmt(peak) + ")";
            sev = Severity::LOW;
            return true;
        }
        reason.clear();
        return false;
    }

private:
    static std::string fmt(double v)
    {
        std::ostringstream o;
        o << std::fixed << std::setprecision(2) << v;
        return o.str();
    }
};

// ============================================================
//  RESPONDER
// ============================================================
enum class ActionType
{
    INVESTIGATE, ISOLATE, FIREWALL_RULE, RATE_LIMIT, RECOVER
};

inline std::string actionStr(ActionType a)
{
    switch (a)
    {
    case ActionType::INVESTIGATE:
        return "Investigate";
    case ActionType::ISOLATE:
        return "Isolate";
    case ActionType::FIREWALL_RULE:
        return "Firewall Rule";
    case ActionType::RATE_LIMIT:
        return "Rate Limit";
    case ActionType::RECOVER:
        return "Recover";
    }
    return "?";
}

inline int actionCost(ActionType a)
{
    switch (a)
    {
    case ActionType::INVESTIGATE:
        return 0;
    case ActionType::ISOLATE:
        return 150;
    case ActionType::FIREWALL_RULE:
        return 80;
    case ActionType::RATE_LIMIT:
        return 60;
    case ActionType::RECOVER:
        return 200;
    }
    return 0;
}

class Responder
{
public:
    int budget;
    int spent = 0;
    int successfulActions = 0;
    int failedActions     = 0;

    int investigated = 0;
    int isolated     = 0;
    int firewalled   = 0;
    int rateLimited  = 0;
    int recovered    = 0;

    Responder(int b) : budget(b) {}

    int remaining() const
    {
        return budget - spent;
    }

    bool perform(Graph& g, int nodeId, ActionType a,
                 std::string& outMsg, AuditLog& log)
    {
        int cost = actionCost(a);
        if (spent + cost > budget)
        {
            outMsg = "Insufficient budget (needs " + std::to_string(cost) +
                     ", remaining " + std::to_string(remaining()) + ")";
            log.record("ACTION_FAIL", actionStr(a) + " node#" + std::to_string(nodeId) +
                       " - " + outMsg);
            ++failedActions;
            return false;
        }
        Node& n = g.node(nodeId);
        bool ok = false;

        switch (a)
        {
        case ActionType::INVESTIGATE:
            ++investigated;
            outMsg = "Inspected '" + n.name + "': CPU " +
                     fmt1(n.currentCpu) + "%, Traffic " +
                     fmt1(n.currentTraffic) + "MB/s, Conns " +
                     std::to_string(n.currentConns);
            ok = true;
            break;

        case ActionType::ISOLATE:
            if (n.status == NodeStatus::ISOLATED)
            {
                outMsg = "Node already isolated";
                break;
            }
            n.status = NodeStatus::ISOLATED;
            g.rebuildLiveAdj();
            ++isolated;
            outMsg = "Node '" + n.name + "' isolated from network";
            ok = true;
            break;
        case ActionType::FIREWALL_RULE:
            n.firewalled = true;
            ++n.firewallRules;
            ++firewalled;
            n.currentTraffic = std::max(n.normalTraffic, n.currentTraffic * 0.7);
            n.currentConns   = std::max(n.normalConns,   (int)(n.currentConns * 0.7));
            n.currentCpu     = std::max(n.normalCpu,     n.currentCpu * 0.7);
            outMsg = "Firewall rule #" + std::to_string(n.firewallRules) +
                     " applied on '" + n.name + "'";
            ok = true;
            break;

        case ActionType::RATE_LIMIT:
            n.rateLimited = true;
            ++rateLimited;
            n.currentTraffic = std::max(n.normalTraffic, n.currentTraffic * 0.5);
            n.currentConns   = std::max(n.normalConns,   (int)(n.currentConns * 0.5));
            n.currentCpu     = std::max(n.normalCpu,     n.currentCpu * 0.5);
            outMsg = "Traffic rate-limited on '" + n.name + "'";
            ok = true;
            break;


        case ActionType::RECOVER:
            n.status = NodeStatus::RECOVERED;
            n.resetMeasurements();
            n.resetDefenses();
            g.rebuildLiveAdj();
            ++recovered;
            outMsg = "Node '" + n.name + "' fully recovered";
            ok = true;
            break;
        }

        if (ok)
        {
            spent += cost;
            ++successfulActions;
            log.record("ACTION_OK", actionStr(a) + " node#" + std::to_string(nodeId) +
                       " (" + n.name + ") cost=" + std::to_string(cost) + " | " + outMsg);
        }
        else
        {
            ++failedActions;
            log.record("ACTION_FAIL", actionStr(a) + " node#" + std::to_string(nodeId) +
                       " | " + outMsg);
        }
        return ok;
    }

private:
    static std::string fmt1(double v)
    {
        std::ostringstream o;
        o << std::fixed << std::setprecision(1) << v;
        return o.str();
    }
};

// ============================================================
//  SIMULATOR
// ============================================================
struct SimStats
{
    int totalIncidents     = 0;
    int detectedIncidents  = 0;
    int containedIncidents = 0;
    int totalAlerts        = 0;
    int steps              = 0;
};

class Simulator
{
public:
    Graph                    graph;
    std::vector<Incident>    incidents;
    std::priority_queue<Alert> alertQueue;
    std::vector<Alert>       allAlerts;
    AuditLog                 log;
    Responder                responder;
    std::mt19937             rng;
    int                      alertCounter    = 1;
    int                      incidentCounter = 1;
    SimStats                 stats;
    bool                     quitRequested   = false;

    Simulator(uint32_t seed)
        : log("audit_log.txt", "audit_log.csv"),
          responder(1000),
          rng(seed) {}

    // ---------- topology ----------
    void buildCity()
    {
        int fw = graph.addNode("EdgeFirewall", "10.0.0.1", NodeType::FIREWALL);
        int r1 = graph.addNode("CoreRouter",   "10.0.0.2", NodeType::ROUTER);
        int r2 = graph.addNode("DMZRouter",    "10.0.0.3", NodeType::ROUTER);
        int s1 = graph.addNode("WebServer",    "10.0.1.10", NodeType::SERVER);
        int s2 = graph.addNode("MailServer",   "10.0.1.11", NodeType::SERVER);
        int db = graph.addNode("CityDB",       "10.0.2.10", NodeType::DATABASE);
        int w1 = graph.addNode("WS_Finance",   "10.0.3.10", NodeType::WORKSTATION);
        int w2 = graph.addNode("WS_HR",        "10.0.3.11", NodeType::WORKSTATION);
        int w3 = graph.addNode("WS_Eng",       "10.0.3.12", NodeType::WORKSTATION);

        graph.addEdge(fw, r1, 2.0);
        graph.addEdge(fw, r2, 3.0);
        graph.addEdge(r1, s1, 5.0);
        graph.addEdge(r1, s2, 6.0);
        graph.addEdge(r2, db, 8.0);
        graph.addEdge(r1, w1, 4.0);
        graph.addEdge(r1, w2, 4.5);
        graph.addEdge(r2, w3, 5.5);
        graph.addEdge(s1, db, 7.0);
        graph.addEdge(s2, w2, 6.5);

        log.record("SETUP", "City network built with " +
                   std::to_string(graph.size()) + " nodes");
    }

    // ---------- incident generation ----------
    void generateIncidents(int count)
    {
        std::uniform_int_distribution<int> nodeDist(1, graph.size() - 1);
        std::uniform_int_distribution<int> typeDist(0, 5);
        std::uniform_int_distribution<int> sevDist(1, 4);

        for (int i = 0; i < count; ++i)
        {
            Incident inc;
            inc.id          = incidentCounter++;
            inc.targetNode  = nodeDist(rng);
            inc.type        = (IncidentType)typeDist(rng);
            inc.severityBase= sevDist(rng);
            inc.description = incidentStr(inc.type) + " targeting node '" +
                              graph.node(inc.targetNode).name + "'";
            incidents.push_back(inc);
            stats.totalIncidents++;
            log.record("INCIDENT_GEN", "ID#" + std::to_string(inc.id) + " " + inc.description);
        }
        Utils::ok(std::to_string(count) + " incidents generated (seeded)");
    }

    // ---------- apply incident effects ----------
    void applyIncidentEffect(Incident& inc)
    {
        Node& n = graph.node(inc.targetNode);
        if (n.status == NodeStatus::ISOLATED) return;
        double factor = 1.0;
        switch (inc.severityBase)
        {
        case 1:
            factor = 1.30;
            break;
        case 2:
            factor = 1.70;
            break;
        case 3:
            factor = 2.40;
            break;
        case 4:
            factor = 3.50;
            break;
        }
        n.currentCpu = std::min(100.0, n.currentCpu * factor);
        n.currentTraffic *= factor;
        n.currentConns    = (int)(n.currentConns * factor);
        if (inc.severityBase >= 3) n.status = NodeStatus::INFECTED;
        if (inc.severityBase == 4) n.status = NodeStatus::COMPROMISED;
    }

    // ---------- detection step ----------
    void detectionStep()
    {
        Utils::section("Step " + std::to_string(stats.steps + 1) +
                       ": Detection & Alert Prioritization");
        ++stats.steps;
        int newAlerts = 0;

        for (auto& inc : incidents)
        {
            if (inc.resolved) continue;
            Node& n = graph.node(inc.targetNode);
            if (!inc.effectApplied)
            {
                if (n.status == NodeStatus::ISOLATED)
                {
                    inc.resolved = true;
                    log.record("BLOCKED", "Incident#" + std::to_string(inc.id) +
                               " blocked: node '" + n.name + "' already isolated");
                    continue;
                }
                applyIncidentEffect(inc);
                inc.effectApplied = true;
            }
            std::string reason;
            Severity sev;
            if (!Detector::evaluate(n, reason, sev))
            {
                if (inc.detected)
                {
                    inc.resolved = true;
                    ++stats.containedIncidents;
                    log.record("CONTAINED", "Incident#" + std::to_string(inc.id) +
                               " no longer anomalous at node '" + n.name + "'");
                }
                continue;
            }
            if (inc.detected) continue; // already queued

            Alert a;
            a.id         = alertCounter++;
            a.nodeId     = inc.targetNode;
            a.incidentId = inc.id;
            a.severity   = sev;
            a.reason     = reason;
            a.time       = Utils::timestamp();
            alertQueue.push(a);
            allAlerts.push_back(a);
            inc.detected = true;
            stats.detectedIncidents++;
            stats.totalAlerts++;
            ++newAlerts;
            log.record("ALERT", "ID#" + std::to_string(a.id) + " [" + sevStr(a.severity) +
                       "] node='" + n.name + "' incident#" +
                       std::to_string(inc.id) + " :: " + reason);

            std::cout << "  " << Color::BOLD << "Alert #" << a.id << Color::RESET
                      << "  " << Utils::sevTag(sevStr(a.severity))
                      << "  node=" << Color::CYAN << n.name << Color::RESET
                      << "  (" << incidentStr(inc.type) << ")\n";
        }
        if (newAlerts == 0) Utils::info("No new anomalies detected this step.");
        else Utils::warn(std::to_string(newAlerts) + " new alert(s) queued.");
    }
    bool incidentResolved(int id) const
    {
        for (auto& i : incidents) if (i.id == id) return i.resolved;
        return true;
    }

    void purgeStaleAlerts()
    {
        std::priority_queue<Alert> fresh;
        while (!alertQueue.empty())
        {
            if (!incidentResolved(alertQueue.top().incidentId))
                fresh.push(alertQueue.top());
            alertQueue.pop();
        }
        alertQueue.swap(fresh);
    }

    // ---------- response console ----------

    void responseConsole()
    {
        while (!alertQueue.empty() && !quitRequested)
        {
            purgeStaleAlerts();
            if (alertQueue.empty()) break;
            Utils::section("Alert Queue - Highest Severity First");

            auto copy = alertQueue;
            int shown = 0;

            // Table header
            std::cout << "\n"
                      << std::left
                      << std::setw(10) << "ID"
                      << std::setw(14) << "SEVERITY"
                      << std::setw(20) << "NODE"
                      << "REASON\n";

            std::cout << std::string(100, '-') << "\n";

            // Display alerts in priority order
            while (!copy.empty() && shown < 8)
            {
                const Alert& alert = copy.top();

                std::string id = "[" + std::to_string(alert.id) + "]";
                std::string severity = sevStr(alert.severity);
                std::string nodeName = graph.node(alert.nodeId).name;

                std::cout << std::left
                          << std::setw(10) << id
                          << std::setw(14) << severity
                          << std::setw(20) << nodeName
                          << alert.reason << "\n";

                copy.pop();
                ++shown;
            }

            std::cout << std::right;

            if (alertQueue.size() > 8)
            {
                std::cout << Color::DIM
                          << "\n... (" << (alertQueue.size() - 8)
                          << " more)\n"
                          << Color::RESET;
            }

            const Alert cur = alertQueue.top();
            Node& cn = graph.node(cur.nodeId);

            std::cout << "\n" << Color::BOLD << Color::YELLOW
                      << "  Top alert -> #" << cur.id << " "
                      << sevStr(cur.severity) << Color::RESET
                      << "  on node '" << cn.name << "'\n";

            std::cout << "  Budget: " << Color::GREEN << responder.remaining()
                      << Color::RESET << " / " << responder.budget
                      << "  |  Alerts left: " << alertQueue.size() << "\n";

            std::cout << "\n  Actions:\n"
                      << "   [1] Investigate  (0)\n"
                      << "   [2] Isolate      (150)\n"
                      << "   [3] Firewall Rule(80)\n"
                      << "   [4] Rate Limit   (60)\n"
                      << "   [5] Recover      (200)\n"
                      << "   [6] Skip         (0 - dismiss without acting)\n"
                      << "   [7] Skip ALL     (clear queue)\n"
                      << "   [0] Quit\n";

            int choice = Utils::readInt("  Choice: ", 0, 7);

            if (choice == 0)
            {
                quitRequested = true;
                break;
            }

            if (choice == 6)
            {
                log.record("SKIP", "Alert#" + std::to_string(cur.id) + " skipped");
                alertQueue.pop();
                continue;
            }

            if (choice == 7)
            {
                log.record("SKIP_ALL", "Cleared " +
                           std::to_string(alertQueue.size()) +
                           " alert(s) from queue");

                while (!alertQueue.empty())
                {
                    alertQueue.pop();
                }
                break;
            }

            ActionType a;

            switch (choice)
            {
            case 1:
                a = ActionType::INVESTIGATE;
                break;
            case 2:
                a = ActionType::ISOLATE;
                break;
            case 3:
                a = ActionType::FIREWALL_RULE;
                break;
            case 4:
                a = ActionType::RATE_LIMIT;
                break;
            default:
                a = ActionType::RECOVER;
                break;
            }
            if (cn.status == NodeStatus::ISOLATED &&
                    a != ActionType::RECOVER && a != ActionType::INVESTIGATE)
            {
                Utils::info("Node is isolated. Choose Recover (5), Investigate (1) or Skip (6).");
                Utils::pause();
                continue;
            }
            std::string msg;
            bool ok = responder.perform(graph, cur.nodeId, a, msg, log);
            if (ok)
            {
                Utils::ok(msg);
                bool stillBad = false;
                if (a == ActionType::FIREWALL_RULE || a == ActionType::RATE_LIMIT)
                {
                    std::string r;
                    Severity s;
                    stillBad = Detector::evaluate(cn, r, s);   // is the node still anomalous?
                }
                if (a != ActionType::INVESTIGATE && a != ActionType::ISOLATE && !stillBad)
                    alertQueue.pop();                          // keep the alert if still anomalous
                // Isolate keeps the alert so Recover is still possible

                if (a == ActionType::RECOVER)         // only a real recovery counts as contained
                {
                    for (auto& inc : incidents)
                    {
                        if (inc.id == cur.incidentId && !inc.resolved)
                        {
                            inc.resolved = true;
                            ++stats.containedIncidents;
                            log.record("CONTAINED", "Incident#" + std::to_string(inc.id) +
                                       " contained by " + actionStr(a));
                            break;
                        }
                    }
                }
            }

            else
            {
                Utils::err(msg);
                Utils::warn("Alert stays in queue. Try a cheaper action or Skip.");
                Utils::pause();
            }
        }
    }


    // ---------- network view ----------
    // ---------- network view ----------
    void showNetwork()
    {
        Utils::section("Virtual City Network - Node Status");

        // Header
        std::cout << "  " << Color::BOLD
                  << std::left << std::setw(4)  << "ID"
                  << std::setw(15) << "Node"
                  << std::setw(14) << "IP"
                  << std::setw(16) << "Type"
                  << std::setw(14) << "Status"
                  << std::setw(8)  << "CPU%"
                  << std::setw(10) << "Traffic"
                  << std::setw(8)  << "Conns"
                  << Color::RESET << "\n";

        // Force the line to be 90 chars long so it covers Conns

        std::cout << "  " << Color::CYAN;
        for (int i = 0; i < 90; ++i) std::cout << "\u2550"; // ═
        std::cout << "\n" << Color::RESET;
        // Node data loop
        for (auto& n : graph.nodes)
        {
            std::cout << "  " << std::left
                      << std::setw(4)  << n.id
                      << std::setw(15) << n.name
                      << std::setw(14) << n.ip
                      << std::setw(16) << typeStr(n.type);
            std::cout << statusColor(n.status) << std::setw(14)
                      << statusStr(n.status) << Color::RESET;
            std::cout << std::fixed << std::setprecision(1)
                      << std::setw(8) << n.currentCpu
                      << std::setw(10) << n.currentTraffic
                      << std::setw(8) << n.currentConns;
            if (n.firewalled)   std::cout << Color::BLUE << " [FW x" << n.firewallRules << "]" << Color::RESET;
            if (n.rateLimited)  std::cout << Color::YELLOW << " [RATE]" << Color::RESET;
            std::cout << "\n";
        }
    }

    // ---------- graph algorithm demo ----------
    void runAlgorithms()
    {
        Utils::section("Graph Algorithm Analysis");

        // BFS reachability from EdgeFirewall (id 0)
        auto reach = graph.bfs(0);
        std::cout << "  " << Color::BOLD << "BFS reachability from EdgeFirewall:"
                  << Color::RESET << "\n    ";
        for (int i : reach) std::cout << graph.node(i).name << "  ";
        std::cout << "\n    (" << reach.size() << " of " << graph.size()
                  << " nodes reachable)\n";

        // DFS connected components
        auto comps = graph.dfsComponents();
        std::cout << "\n  " << Color::BOLD << "DFS connected components: "
                  << Color::RESET << comps.size() << "\n";
        for (size_t i = 0; i < comps.size(); ++i)
        {
            std::cout << "    Component " << (i + 1) << ": ";
            for (int id : comps[i]) std::cout << graph.node(id).name << "  ";
            std::cout << "\n";
        }

        // Dijkstra from firewall to DB
        int db = -1;
        for (auto& n : graph.nodes) if (n.type == NodeType::DATABASE)
            {
                db = n.id;
                break;
            }
        if (db >= 0)
        {
            auto path = graph.dijkstra(0, db);
            std::cout << "\n  " << Color::BOLD
                      << "Dijkstra lowest-latency path EdgeFirewall -> CityDB:"
                      << Color::RESET << "\n    ";
            if (path.empty()) std::cout << Color::RED << "No path (unreachable)" << Color::RESET;
            else
            {
                for (size_t i = 0; i < path.size(); ++i)
                {
                    std::cout << graph.node(path[i]).name;
                    if (i + 1 < path.size()) std::cout << " -> ";
                }
                std::cout << "\n    Latency: " << graph.pathLatency(path) << " ms";
            }
            std::cout << "\n";

            // BFS propagation path
            auto bpath = graph.bfsPath(0, db);
            std::cout << "\n  " << Color::BOLD
                      << "BFS propagation (fewest hops) EdgeFirewall -> CityDB:"
                      << Color::RESET << "\n    ";
            if (bpath.empty()) std::cout << Color::RED << "No path" << Color::RESET;
            else
            {
                for (size_t i = 0; i < bpath.size(); ++i)
                {
                    std::cout << graph.node(bpath[i]).name;
                    if (i + 1 < bpath.size()) std::cout << " -> ";
                }
            }
            std::cout << "\n";
        }
    }

    // ---------- final report ----------
    void printFinalReport()
    {
        Utils::banner("FINAL PERFORMANCE REPORT");
        double detRate = stats.totalIncidents > 0
                         ? 100.0 * stats.detectedIncidents / stats.totalIncidents : 0.0;
        double conRate = stats.detectedIncidents > 0
                         ? 100.0 * stats.containedIncidents / stats.detectedIncidents : 0.0;
        int    totalActions = responder.successfulActions + responder.failedActions;
        double efficiency   = totalActions > 0
                              ? 100.0 * responder.successfulActions / totalActions : 0.0;
        double budgetUsed   = responder.budget > 0
                              ? 100.0 * responder.spent / responder.budget : 0.0;
        // Uptime = nodes still NORMAL/RECOVERED out of total
        int healthy = 0;
        for (auto& n : graph.nodes)
            if (n.status == NodeStatus::NORMAL || n.status == NodeStatus::RECOVERED) ++healthy;
        double uptime = 100.0 * healthy / graph.size();

        auto row = [](const std::string& k, const std::string& v)
        {
            std::cout << "  " << std::left << std::setw(28) << k
                      << Color::BOLD << Color::CYAN << v << Color::RESET << "\n";
        };

        std::cout << "\n  " << Color::BOLD << "Session metrics" << Color::RESET << "\n";
        Utils::divider('-', 60, Color::DIM);
        row("Total incidents",       std::to_string(stats.totalIncidents));
        row("Detected incidents",    std::to_string(stats.detectedIncidents));
        row("Contained incidents",   std::to_string(stats.containedIncidents));
        row("Total alerts raised",   std::to_string(stats.totalAlerts));
        row("Simulation steps",      std::to_string(stats.steps));
        std::cout << "\n";
        row("Detection rate",        fmtPct(detRate));
        row("Containment rate",      fmtPct(conRate));
        row("Response efficiency",   fmtPct(efficiency));
        row("Network uptime",        fmtPct(uptime));

        std::cout << "\n  " << Color::BOLD << "Responder statistics" << Color::RESET << "\n";
        Utils::divider('-', 60, Color::DIM);
        row("Budget spent",          std::to_string(responder.spent) + " / " +
            std::to_string(responder.budget) + " (" +
            fmtPct(budgetUsed) + ")");
        row("Successful actions",    std::to_string(responder.successfulActions));
        row("Failed actions",        std::to_string(responder.failedActions));
        row("Investigations",        std::to_string(responder.investigated));
        row("Isolations",            std::to_string(responder.isolated));
        row("Firewall rules",        std::to_string(responder.firewalled));
        row("Rate-limits",           std::to_string(responder.rateLimited));
        row("Recoveries",            std::to_string(responder.recovered));

        std::cout << "\n  " << Color::DIM << "Audit log written to audit_log.txt and audit_log.csv ("
                  << log.count() << " entries)" << Color::RESET << "\n";
        Utils::divider('=', 78, Color::CYAN);
    }

    // ---------- session driver ----------
    void runSession()
    {
        while (!quitRequested)
        {
            Utils::clear();
            Utils::banner("CYBERSHIELD SECURITY");
            showNetwork();
            std::cout << "\n  " << Color::CYAN << "\u2554"; // ╔
            for (int i = 0; i < 37; ++i) std::cout << "\u2550"; // ═
            std::cout << "\u2557\n" << Color::RESET; // ╗

            std::cout << "  " << Color::CYAN << "\u2551" << Color::RESET << Color::WHITE << "           MAIN COMMANDS             " << Color::CYAN << "\u2551\n" << Color::RESET;
            std::cout << "  " << Color::CYAN << "\u2560"; // ╠
            for (int i = 0; i < 37; ++i) std::cout << "\u2550"; // ═
            std::cout << "\u2563\n" << Color::RESET; // ╣

            // Notice the exact length printed for each line to keep borders aligned
            std::cout << "  " << Color::CYAN << "\u2551 " << Color::GREEN << "1. Next detection step              " << Color::CYAN << "\u2551\n" << Color::RESET;
            std::cout << "  " << Color::CYAN << "\u2551 " << Color::YELLOW << "2. Respond to alerts                " << Color::CYAN << "\u2551\n" << Color::RESET;
            std::cout << "  " << Color::CYAN << "\u2551 " << Color::BLUE << "3. Graph algorithm analysis         " << Color::CYAN << "\u2551\n" << Color::RESET;
            std::cout << "  " << Color::CYAN << "\u2551 " << Color::WHITE << "4. Finish & final report            " << Color::CYAN << "\u2551\n" << Color::RESET;
            std::cout << "  " << Color::CYAN << "\u2551 " << Color::RED << "0. Quit                             " << Color::CYAN << "\u2551\n" << Color::RESET;

            std::cout << "  " << Color::CYAN << "\u255A"; // ╚
            for (int i = 0; i < 37; ++i) std::cout << "\u2550"; // ═
            std::cout << "\u255D\n\n" << Color::RESET; // ╝
            int c = Utils::readInt("\n  Choose option: ", 0, 4);
            switch (c)
            {
            case 0:
                quitRequested = true;
                log.record("SESSION", "User quit");
                break;
            case 1:
                detectionStep();
                Utils::pause();
                break;
            case 2:
                if (alertQueue.empty())
                {
                    Utils::info("Alert queue is empty.");
                    Utils::pause();
                }
                else
                {
                    responseConsole();
                    Utils::pause();
                }
                break;
            case 3:
                runAlgorithms();
                Utils::pause();
                break;
            case 4:
                quitRequested = true;
                break;
            }
        }
        log.record("SESSION", "Simulation ended. Steps=" + std::to_string(stats.steps) +
                   " Alerts=" + std::to_string(stats.totalAlerts));
        log.flush();
    }
private:
    static std::string fmtPct(double v)
    {
        std::ostringstream o;
        o << std::fixed << std::setprecision(1) << v << " %";
        return o.str();
    }
};

// ============================================================
//  MAIN
// ============================================================
int main()
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    if (GetConsoleMode(hOut, &dwMode))
    {
        dwMode |= 0x0004; // ENABLE_VIRTUAL_TERMINAL_PROCESSING
        SetConsoleMode(hOut, dwMode);
    }
#endif
    Utils::clear();
    Utils::banner("CYBERSHIELD   SECURITY");
    Utils::info("Virtual city network security simulator (seeded, deterministic)");
    std::cout << "\n";

    int seed = Utils::readInt("  Enter seed value (e.g. 42): ", 0, 2147483647);
    int incCount = Utils::readInt("  How many incidents to generate? (1-25): ", 1, 25);

    Simulator sim((uint32_t)seed);
    sim.buildCity();
    sim.generateIncidents(incCount);

    Utils::pause();
    sim.runSession();
    sim.printFinalReport();

    std::cout << "\n" << Color::GREEN << Color::BOLD
              << "       Thank you for using CyberShield      " << Color::RESET << "\n\n";
    return 0;
}
