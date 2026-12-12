# CyberShield – Virtual City Network Security Simulator

A C++ console-based cybersecurity simulator that allows users to monitor a virtual city network, detect simulated security incidents, prioritise alerts and respond to threats using a limited security budget.

## Overview

CyberShield is an educational network security simulator developed using C++17. It represents a virtual city network containing nine interconnected devices, including routers, servers, workstations, a database server and a firewall.

The system generates simulated security incidents, monitors changes in device activity and identifies unusual behaviour through threshold-based anomaly detection. Users act as Cyber Defence Administrators and choose appropriate responses based on alert severity and the available security budget.

CyberShield provides a practical way to understand network security concepts, incident handling, graph algorithms and resource management in a safe environment.

## Features

- **Virtual Network Simulation:** Models nine network devices connected through a weighted graph.
- **Incident Generation:** Generates security incidents using a seeded random number generator.
- **Anomaly Detection:** Identifies unusual CPU usage, network traffic and connection counts.
- **Alert Prioritisation:** Organises alerts using a priority queue based on severity.
- **Incident Response:** Provides investigation, isolation, firewall rules, rate limiting and recovery.
- **Security Budget:** Manages a fixed budget of 1,000 units for response actions.
- **Graph Algorithms:** Implements BFS, DFS and Dijkstra's algorithm for network analysis.
- **Network Monitoring:** Displays device information, security status and network activity.
- **Audit Logging:** Records session activities in TXT and CSV formats.
- **Performance Report:** Displays a summary of incidents, alerts, response actions and session results.

## Virtual Network

The simulated network contains nine devices:

| ID | Device | Type |
|---|---|---|
| 0 | EdgeFirewall | Firewall |
| 1 | CoreRouter | Router |
| 2 | DMZRouter | Router |
| 3 | WebServer | Server |
| 4 | MailServer | Server |
| 5 | CityDB | Database Server |
| 6 | WS_Finance | Workstation |
| 7 | WS_HR | Workstation |
| 8 | WS_Eng | Workstation |

The network uses an adjacency-list representation with weighted connections to represent link latency.

## Detection and Severity Levels

CyberShield evaluates three measurements for each device:

- CPU usage
- Network traffic
- Active connections

Based on the deviation from normal baseline values, the detector assigns one of four severity levels:

| Severity | Meaning |
|---|---|
| LOW | Minor unusual activity |
| MEDIUM | Moderate unusual activity |
| HIGH | Significant unusual activity |
| CRITICAL | Severe unusual activity |

Alerts are arranged so that higher-severity alerts are handled first.

## Available Response Actions

The administrator can choose from the following actions:

| Action | Cost |
|---|---:|
| Investigate | 0 units |
| Isolate | 150 units |
| Add Firewall Rule | 80 units |
| Apply Rate Limit | 60 units |
| Recover | 200 units |
| Skip Alert | Free |
| Skip All Alerts | Free |

The total security budget is limited to 1,000 units per session.

## Graph Algorithms

CyberShield uses three graph algorithms to analyse the virtual network:

- **Breadth-First Search (BFS):** Identifies reachable devices and finds paths with the fewest connections.
- **Depth-First Search (DFS):** Identifies connected components in the network.
- **Dijkstra's Algorithm:** Finds the route with the lowest total link latency.

These algorithms help demonstrate how isolating a device affects network connectivity and routing.

## Technologies Used

| Technology | Purpose |
|---|---|
| C++17 | Main programming language |
| GNU GCC | C++ compiler |
| Code::Blocks | Development environment |
| Standard Template Library (STL) | Containers and algorithms |
| Windows API (`windows.h`) | Windows console support |

No external libraries or database systems are required.

## Project Structure

```text
CyberShield/
│
├── main.cpp       # Main C++ source code
└── README.md      # Project documentation
```

The complete application is implemented in a single C++ source file.

## Getting Started

### Requirements

- Windows, Linux or another compatible operating system
- A C++ compiler with C++17 support
- A terminal that supports ANSI colours and UTF-8 characters

### Compilation

If you have GCC installed, open a terminal in the project directory and run:

**Windows:**

```bash
g++ -std=c++17 main.cpp -o CyberShield.exe
```

**Linux:**

```bash
g++ -std=c++17 main.cpp -o CyberShield
```

### Running the Program

**Windows:**

```bash
CyberShield.exe
```

**Linux:**

```bash
./CyberShield
```

You can also open the project in Code::Blocks, build it and run it using the IDE.

## How to Use

1. Start the program.
2. Enter a random seed and the number of incidents.
3. View the virtual network and its current device statuses.
4. Run the detection step to generate and prioritise security alerts.
5. Review the alerts and select appropriate response actions.
6. Monitor how your actions affect the network and remaining budget.
7. Run the graph analysis to examine connectivity and routing.
8. Finish the session to generate the final performance report and audit logs.

## Project Limitations

CyberShield is designed for educational simulation rather than real-world network protection.

- It does not monitor actual network traffic or capture packets.
- All generated incidents take effect during the first detection step.
- Incidents do not spread between devices.
- Different incident types currently share the same numerical effect.
- Detection uses fixed thresholds and predefined baseline values.
- The network topology is fixed and cannot be customised during a session.

## Future Improvements

Possible improvements include:

- Introducing step-by-step incident generation.
- Simulating incident propagation between connected devices.
- Giving different incident types unique effects.
- Improving anomaly detection with adaptive thresholds.
- Adding configurable network topologies.
- Improving audit logging and reporting options.

## Educational Purpose

This project demonstrates how C++ programming concepts can be applied to network security simulation. It combines object-oriented programming, data structures, random number generation, file handling, priority queues and graph algorithms in one application.

**CyberShield is a simulation only. It does not perform real network monitoring, intrusion detection or cyberattacks.**

## Authors

Developed by:

| Team Member | Assigned Tasks |
|---|---|
| **Samiha Hafsa Sneha** | Project Proposal, Backend Development, Report Writing |
| **Abida Jahan Nina** | Project Proposal Writing, Report Writing |
| **Rafsan Jani Ratan** | Methodology Writing, Report Writing |
| **Affan Bin Alam Sami** | Report Writing |
| **Tasmia Tahmid Prova** | Report Writing |

**Course:** CSE 100 – Software Development Project 1  
**Department:** Computer Science and Engineering (CSE)  
**Institution:** Bangladesh University of Business and Technology (BUBT)

**Project:** CyberShield – Virtual City Network Security Simulator

**Language:** C++17
