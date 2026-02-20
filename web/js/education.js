// Education Layer - Progressive Learning System
// Manages tier-based feature unlocking and interactive tutorials.

const TIERS = [
    {
        id: 1,
        name: 'Network Observer',
        icon: '\u{1F50D}',
        pages: ['dashboard', 'traffic'],
        dashboardFeatures: ['stat-uptime', 'stat-device', 'traffic-chart'],
        tutorial: [
            {
                title: 'Welcome to Network Security Monitoring',
                content: `
                    <p>This tool passively monitors your network by capturing and analysing every packet that flows through your network interface.</p>
                    <p><strong>Passive monitoring</strong> means it only <em>listens</em> -- it never sends any traffic of its own. Think of it as a security camera for your network.</p>
                    <p>In this first tier, you will learn the fundamentals: what packets are, how to read traffic, and what normal network behaviour looks like.</p>
                    <div class="edu-tip">Everything you see is real, live data from your own network. The monitor started capturing as soon as it launched.</div>
                `,
            },
            {
                title: 'What Is a Packet?',
                content: `
                    <p>All data on a network travels in small chunks called <strong>packets</strong>. Whether you are loading a web page, streaming video, or sending an email, the data is broken into packets for transmission.</p>
                    <p>Each packet contains:</p>
                    <ul>
                        <li><strong>Headers</strong> -- metadata like source address, destination address, protocol, and flags</li>
                        <li><strong>Payload</strong> -- the actual data being transferred</li>
                    </ul>
                    <p>A single web page load can generate hundreds of packets. The monitor captures each one and extracts the header information for analysis.</p>
                `,
            },
            {
                title: 'IP Addresses: Source and Destination',
                content: `
                    <p>Every packet has a <strong>source IP</strong> (where it came from) and a <strong>destination IP</strong> (where it is going). IP addresses are like postal addresses for devices on the network.</p>
                    <p>You will see two kinds:</p>
                    <ul>
                        <li><strong>Private IPs</strong> (e.g. <code>192.168.x.x</code>, <code>10.x.x.x</code>) -- devices on your local network</li>
                        <li><strong>Public IPs</strong> -- servers and services on the internet</li>
                    </ul>
                    <p>Common private ranges: <code>192.168.0.0/16</code>, <code>10.0.0.0/8</code>, <code>172.16.0.0/12</code></p>
                    <div class="edu-tip">Most traffic you see will be between a private IP (your device) and a public IP (a server somewhere on the internet).</div>
                `,
            },
            {
                title: 'Protocols: TCP, UDP, and ICMP',
                content: `
                    <p>The <strong>protocol</strong> tells you how the data is being sent:</p>
                    <ul>
                        <li><strong>TCP</strong> (Transmission Control Protocol) -- reliable, ordered delivery. Used for web browsing (HTTP/HTTPS), email, file transfers. A connection is established before data flows.</li>
                        <li><strong>UDP</strong> (User Datagram Protocol) -- fast, no guaranteed delivery. Used for DNS lookups, video streaming, gaming, and VoIP. No connection setup needed.</li>
                        <li><strong>ICMP</strong> (Internet Control Message Protocol) -- network diagnostics. Used by <code>ping</code> and <code>traceroute</code> commands.</li>
                    </ul>
                    <p>On a typical home network, TCP dominates because most internet activity (browsing, streaming) uses it.</p>
                `,
            },
            {
                title: 'Ports: The Doors to Services',
                content: `
                    <p>While IP addresses identify <em>which device</em>, <strong>port numbers</strong> identify <em>which service</em> on that device.</p>
                    <p>Common ports you will see:</p>
                    <ul>
                        <li><code>80</code> -- HTTP (unencrypted web)</li>
                        <li><code>443</code> -- HTTPS (encrypted web)</li>
                        <li><code>53</code> -- DNS (domain name lookups)</li>
                        <li><code>22</code> -- SSH (secure remote access)</li>
                    </ul>
                    <p>Source ports are usually random high numbers (e.g. 50000+). Destination ports tell you what service is being accessed.</p>
                    <div class="edu-tip">If you see traffic to unusual ports, that can be worth investigating -- it might be a misconfigured service or something suspicious.</div>
                `,
            },
            {
                title: 'Reading the Live Packet Feed',
                content: `
                    <p>Navigate to the <strong>Traffic</strong> page in the sidebar. You will see a live stream of packets being captured from your network.</p>
                    <p>Each row shows:</p>
                    <ul>
                        <li><strong>Time</strong> -- when the packet was captured</li>
                        <li><strong>Protocol</strong> -- TCP, UDP, or ICMP</li>
                        <li><strong>Source</strong> -- sender IP and port</li>
                        <li><strong>Destination</strong> -- recipient IP and port</li>
                        <li><strong>Info</strong> -- packet size in bytes</li>
                    </ul>
                    <p>Watch for a minute. You will likely see your device making DNS queries (port 53), HTTPS connections (port 443), and perhaps some broadcast traffic.</p>
                `,
                highlight: '[data-page="traffic"]',
            },
            {
                title: 'The Traffic Chart',
                content: `
                    <p>Back on the <strong>Dashboard</strong>, the traffic chart shows packet volume over the last 2 hours.</p>
                    <p>The blue line shows total packets. The orange dashed line shows SYN packets specifically -- these are TCP connection initiation requests.</p>
                    <p><strong>What to look for:</strong></p>
                    <ul>
                        <li><strong>Spikes</strong> -- sudden increases may indicate large downloads, streaming, or scanning activity</li>
                        <li><strong>Patterns</strong> -- regular spikes might be scheduled tasks or background services</li>
                        <li><strong>Flat lines</strong> -- during quiet hours, minimal traffic is expected</li>
                    </ul>
                    <div class="edu-tip">Over time, you will develop an intuition for what "normal" looks like on your network. Deviations from normal are often the first sign of something interesting.</div>
                `,
                highlight: '#traffic-chart',
            },
            {
                title: 'Tier 1 Complete',
                content: `
                    <p>You now understand the fundamentals of network monitoring:</p>
                    <ul>
                        <li>What packets are and how they carry data</li>
                        <li>How IP addresses identify devices</li>
                        <li>What protocols (TCP, UDP, ICMP) mean</li>
                        <li>How to read the live packet feed</li>
                        <li>How to interpret traffic patterns</li>
                    </ul>
                    <p>In the next tier, you will learn about <strong>alerts</strong> -- how the monitor detects suspicious activity and what to do about it.</p>
                    <p>Click <strong>Complete</strong> below to unlock the Alerts page.</p>
                `,
            },
        ],
    },
    {
        id: 2,
        name: 'Alert Analyst',
        icon: '\u{1F6A8}',
        pages: ['dashboard', 'traffic', 'alerts'],
        dashboardFeatures: ['stat-uptime', 'stat-device', 'stat-total-alerts', 'stat-unacked', 'stat-rules', 'traffic-chart', 'protocol-chart', 'recent-alerts'],
        tutorial: [
            {
                title: 'Introduction to Alerts',
                content: `
                    <p>An <strong>alert</strong> is generated when the monitor detects something suspicious or noteworthy in the network traffic.</p>
                    <p>Not every alert means you are under attack. Many alerts are informational or may be false positives. Learning to read and triage alerts is a core security skill.</p>
                    <p>You now have access to the <strong>Alerts</strong> page and can see alert information on the Dashboard.</p>
                    <div class="edu-tip">The dashboard now shows Total Alerts, Unacknowledged count, Active Rules, the protocol distribution chart, and recent alerts.</div>
                `,
            },
            {
                title: 'Severity Levels',
                content: `
                    <p>Each alert has a <strong>severity</strong> that indicates its importance:</p>
                    <ul>
                        <li><strong class="severity critical">CRITICAL</strong> -- immediate threat, active exploitation or data breach indicators</li>
                        <li><strong class="severity high">HIGH</strong> -- serious concern, likely malicious activity</li>
                        <li><strong class="severity medium">MEDIUM</strong> -- potentially suspicious, warrants investigation</li>
                        <li><strong class="severity low">LOW</strong> -- informational security events, policy violations</li>
                        <li><strong class="severity info">INFO</strong> -- general observations, no immediate threat</li>
                    </ul>
                    <p>In practice, focus on Critical and High alerts first. Low and Info alerts are useful for building a picture of normal activity.</p>
                `,
            },
            {
                title: 'Port Scans: A Common Alert',
                content: `
                    <p>One of the most common alerts you will see is a <strong>port scan</strong>. This is when someone (or something) systematically probes many ports on a target device.</p>
                    <p>There are three types the monitor detects:</p>
                    <ul>
                        <li><strong>SYN scan</strong> -- sends TCP SYN packets without completing connections. Stealthy and fast.</li>
                        <li><strong>Connect scan</strong> -- completes full TCP handshakes. Slower but works through some firewalls.</li>
                        <li><strong>UDP scan</strong> -- sends UDP packets to discover services. Slower due to lack of responses.</li>
                    </ul>
                    <p>Port scans are often the first step in an attack -- the attacker maps out what services are running before attempting exploitation.</p>
                    <div class="edu-warn">Not all port scans are malicious. Some security tools, network scanners, and even printers can generate scan-like traffic.</div>
                `,
            },
            {
                title: 'Detection Rules',
                content: `
                    <p>Beyond port scans, the monitor uses a <strong>rule engine</strong> (Suricata-format rules) to detect specific attack patterns in packet content.</p>
                    <p>Each rule describes a pattern to look for, such as:</p>
                    <ul>
                        <li>Known malware communication signatures</li>
                        <li>SQL injection attempts in HTTP traffic</li>
                        <li>Suspicious DNS queries</li>
                        <li>Protocol violations</li>
                    </ul>
                    <p>The <strong>Active Rules</strong> counter on the dashboard shows how many detection rules are currently loaded. Each rule has a unique SID (Signature ID).</p>
                `,
            },
            {
                title: 'The Protocol Distribution Chart',
                content: `
                    <p>The <strong>doughnut chart</strong> on the dashboard shows the breakdown of traffic by protocol type.</p>
                    <p><strong>What is normal:</strong></p>
                    <ul>
                        <li>TCP usually dominates (60-80%) -- web browsing, streaming, most apps</li>
                        <li>UDP is typically 15-30% -- DNS queries, streaming protocols, gaming</li>
                        <li>ICMP is minimal -- occasional pings and network diagnostics</li>
                    </ul>
                    <p><strong>Anomalies to watch for:</strong></p>
                    <ul>
                        <li>Unusually high ICMP -- could indicate ping floods or network mapping</li>
                        <li>Sudden shift to mostly UDP -- could indicate DNS amplification or streaming changes</li>
                    </ul>
                `,
                highlight: '#protocol-chart',
            },
            {
                title: 'Acknowledging Alerts',
                content: `
                    <p>When you review an alert and determine what it means, you should <strong>acknowledge</strong> it. This marks it as "reviewed" and reduces noise.</p>
                    <p>On the Alerts page, each alert has an <strong>Acknowledge</strong> button. You can also bulk-acknowledge alerts by severity.</p>
                    <p><strong>Triage workflow:</strong></p>
                    <ul>
                        <li>1. Read the alert message and note the source/destination IPs</li>
                        <li>2. Consider the severity -- is this expected?</li>
                        <li>3. Check if the source IP is a known device on your network</li>
                        <li>4. Acknowledge if understood, investigate further if not</li>
                    </ul>
                    <div class="edu-tip">The Unacknowledged count on the dashboard and the red badge in the sidebar help you track how many alerts need your attention.</div>
                `,
                highlight: '[data-page="alerts"]',
            },
            {
                title: 'Tier 2 Complete',
                content: `
                    <p>You can now detect and triage security events:</p>
                    <ul>
                        <li>Understanding alert severity levels</li>
                        <li>Recognising port scan patterns</li>
                        <li>How detection rules work</li>
                        <li>Reading protocol distribution for anomalies</li>
                        <li>The alert triage workflow</li>
                    </ul>
                    <p>Next, you will learn about <strong>connection tracking</strong> -- understanding flows between devices and mapping your network.</p>
                    <p>Click <strong>Complete</strong> to unlock Connections and Devices.</p>
                `,
            },
        ],
    },
    {
        id: 3,
        name: 'Connection Tracker',
        icon: '\u{1F310}',
        pages: ['dashboard', 'traffic', 'alerts', 'connections', 'devices'],
        dashboardFeatures: ['stat-uptime', 'stat-device', 'stat-total-alerts', 'stat-unacked', 'stat-rules', 'traffic-chart', 'protocol-chart', 'recent-alerts'],
        tutorial: [
            {
                title: 'Packets vs Connections',
                content: `
                    <p>So far you have been looking at individual packets. But packets do not travel alone -- they belong to <strong>connections</strong> (also called flows).</p>
                    <p>A connection is a conversation between two devices. A single web page load might involve:</p>
                    <ul>
                        <li>1 DNS query connection (to resolve the domain name)</li>
                        <li>1 TLS handshake + HTTP connection (to fetch the page)</li>
                        <li>5-20 additional connections (images, scripts, fonts, APIs)</li>
                    </ul>
                    <p>Each connection consists of many packets flowing in both directions. The <strong>Connections</strong> page shows these flows rather than individual packets.</p>
                `,
            },
            {
                title: 'Connection States',
                content: `
                    <p>TCP connections go through states that the monitor tracks:</p>
                    <ul>
                        <li><strong>New</strong> -- a SYN packet was seen, connection is being initiated</li>
                        <li><strong>Established</strong> -- the three-way handshake completed (SYN, SYN-ACK, ACK), data is flowing</li>
                        <li><strong>Closing</strong> -- a FIN packet was seen, the connection is winding down</li>
                        <li><strong>Closed</strong> -- both sides have finished, connection is complete</li>
                    </ul>
                    <p>UDP connections are simpler -- since UDP has no handshake, the monitor marks them as "established" after the first packet.</p>
                    <div class="edu-tip">Many "new" connections that never reach "established" state can indicate a SYN scan or connection failures.</div>
                `,
            },
            {
                title: 'Top Talkers',
                content: `
                    <p>The <strong>Top Talkers</strong> chart on the Connections page shows which IP addresses generate the most traffic.</p>
                    <p>Understanding top talkers helps you:</p>
                    <ul>
                        <li>Identify which devices are most active on your network</li>
                        <li>Spot unexpected data transfers (a smart TV sending gigabytes might be suspicious)</li>
                        <li>Find bandwidth hogs consuming your internet connection</li>
                    </ul>
                    <div class="edu-tip">Check the top talkers periodically. If a device you do not recognise appears, it is worth investigating.</div>
                `,
            },
            {
                title: 'GeoIP: Where Are Your Connections Going?',
                content: `
                    <p>For every public IP address, the monitor can look up its <strong>geographic location</strong> using a GeoIP database.</p>
                    <p>The Connections page shows source and destination countries. This helps you:</p>
                    <ul>
                        <li>Verify that connections go where you expect (e.g. streaming services in your country)</li>
                        <li>Spot unexpected foreign connections (a device connecting to an unusual country)</li>
                        <li>Understand the global reach of your everyday internet use</li>
                    </ul>
                    <p>Note: GeoIP is approximate. CDNs and VPNs can make the geographic origin misleading. A connection to a "US" IP might actually serve content from a local cache.</p>
                `,
                highlight: '[data-page="connections"]',
            },
            {
                title: 'Device Discovery: MAC Addresses',
                content: `
                    <p>While IP addresses can change (DHCP assigns them dynamically), every network device has a permanent <strong>MAC address</strong> -- a unique hardware identifier.</p>
                    <p>MAC addresses look like <code>AA:BB:CC:DD:EE:FF</code> and are split into two parts:</p>
                    <ul>
                        <li>First 3 bytes (<code>AA:BB:CC</code>) -- the <strong>OUI</strong> (Organisationally Unique Identifier), assigned to the manufacturer</li>
                        <li>Last 3 bytes (<code>DD:EE:FF</code>) -- a unique identifier assigned by the manufacturer</li>
                    </ul>
                    <p>The <strong>Devices</strong> page lists every device seen on your network, with vendor names derived from the OUI.</p>
                `,
                highlight: '[data-page="devices"]',
            },
            {
                title: 'Building Your Network Map',
                content: `
                    <p>With connections and devices, you can now build a mental map of your network:</p>
                    <ul>
                        <li><strong>How many devices</strong> are on your network? Do you recognise them all?</li>
                        <li><strong>Who talks to whom?</strong> Which devices connect to external servers?</li>
                        <li><strong>How much data?</strong> Are any devices sending unexpected amounts of data?</li>
                        <li><strong>Where to?</strong> What countries are your devices connecting to?</li>
                    </ul>
                    <div class="edu-warn">Unknown devices on your network could be neighbours on your WiFi, IoT devices you have forgotten about, or potentially unauthorised access.</div>
                `,
            },
            {
                title: 'Tier 3 Complete',
                content: `
                    <p>You can now map and understand your network:</p>
                    <ul>
                        <li>The difference between packets and connections</li>
                        <li>TCP connection states and their meaning</li>
                        <li>Identifying top talkers and bandwidth usage</li>
                        <li>Using GeoIP to understand connection geography</li>
                        <li>Device discovery through MAC addresses and OUI lookup</li>
                    </ul>
                    <p>Next, you will dive into <strong>DNS</strong> -- the protocol that translates domain names to IP addresses. DNS is one of the most revealing protocols for security monitoring.</p>
                    <p>Click <strong>Complete</strong> to unlock the DNS page.</p>
                `,
            },
        ],
    },
    {
        id: 4,
        name: 'DNS Inspector',
        icon: '\u{1F4E1}',
        pages: ['dashboard', 'traffic', 'alerts', 'connections', 'devices', 'dns'],
        dashboardFeatures: ['stat-uptime', 'stat-device', 'stat-total-alerts', 'stat-unacked', 'stat-rules', 'traffic-chart', 'protocol-chart', 'recent-alerts'],
        tutorial: [
            {
                title: 'DNS: The Network\'s Phone Book',
                content: `
                    <p>The <strong>Domain Name System</strong> (DNS) translates human-readable domain names (like <code>example.com</code>) into IP addresses (like <code>93.184.216.34</code>).</p>
                    <p>Almost every network connection starts with a DNS query. Before your browser can connect to a website, it first asks: "What is the IP address of this domain?"</p>
                    <p>This makes DNS traffic incredibly revealing -- it is essentially a log of every service and website your devices communicate with.</p>
                `,
            },
            {
                title: 'Why DNS Matters for Security',
                content: `
                    <p>DNS is a goldmine for security monitoring because:</p>
                    <ul>
                        <li><strong>Visibility</strong> -- even encrypted HTTPS connections need DNS lookups first (unless using Encrypted Client Hello)</li>
                        <li><strong>Malware beacons</strong> -- malware often uses DNS to find its command-and-control servers</li>
                        <li><strong>Data exfiltration</strong> -- attackers can hide stolen data inside DNS queries (DNS tunneling)</li>
                        <li><strong>Policy enforcement</strong> -- DNS reveals if devices are accessing blocked categories</li>
                    </ul>
                    <div class="edu-warn">Traditional DNS (port 53) is completely unencrypted. Anyone on the network path can see every domain name your devices look up.</div>
                `,
            },
            {
                title: 'Plaintext vs Encrypted DNS',
                content: `
                    <p>Traditional DNS sends queries in <strong>plain text</strong> over UDP port 53. This means your ISP, network administrator, or any attacker on the path can see your DNS queries.</p>
                    <p>Modern alternatives encrypt DNS traffic:</p>
                    <ul>
                        <li><strong>DNS over HTTPS (DoH)</strong> -- encrypts DNS inside HTTPS on port 443. Blends in with normal web traffic.</li>
                        <li><strong>DNS over TLS (DoT)</strong> -- encrypts DNS on its own port (853). Easier to identify and block.</li>
                    </ul>
                    <p>The DNS page shows how much of your DNS traffic is plaintext vs encrypted. High plaintext percentages mean your browsing habits are visible on the network.</p>
                `,
                highlight: '[data-page="dns"]',
            },
            {
                title: 'Reading the DNS Query Log',
                content: `
                    <p>The DNS page shows recent queries with:</p>
                    <ul>
                        <li><strong>Domain name</strong> -- what was looked up</li>
                        <li><strong>Query type</strong> -- A (IPv4), AAAA (IPv6), CNAME, MX (mail), etc.</li>
                        <li><strong>Source device</strong> -- which device on your network made the query</li>
                        <li><strong>Response</strong> -- what IP address was returned (if available)</li>
                    </ul>
                    <p>The <strong>Top Domains</strong> chart shows which domains are queried most often. Frequent queries might be:</p>
                    <ul>
                        <li>CDN domains (content delivery, normal)</li>
                        <li>Telemetry/analytics (apps phoning home)</li>
                        <li>Ad networks (advertising trackers)</li>
                    </ul>
                `,
            },
            {
                title: 'Suspicious Domain Detection',
                content: `
                    <p>The monitor flags domains that look suspicious:</p>
                    <ul>
                        <li><strong>High entropy names</strong> -- random-looking strings like <code>x7k9m2.xyz</code> are often generated by malware (DGA -- Domain Generation Algorithm)</li>
                        <li><strong>Unusually long subdomains</strong> -- could indicate DNS tunneling, where data is encoded in the domain name itself</li>
                        <li><strong>Known malicious patterns</strong> -- domains matching known threat intelligence</li>
                    </ul>
                    <p>DNS tunneling works by encoding data in DNS queries: <code>encoded-data.tunnel.attacker.com</code>. The "subdomain" is actually a payload being exfiltrated.</p>
                    <div class="edu-tip">A device making many queries to random-looking domains is worth investigating. It could be malware cycling through generated domain names trying to find its command server.</div>
                `,
            },
            {
                title: 'What DNS Reveals About Your Network',
                content: `
                    <p>Spend a few minutes on the DNS page and you will quickly learn:</p>
                    <ul>
                        <li>Which streaming services are being used (Netflix, YouTube, Spotify domains)</li>
                        <li>Which smart home devices phone home (IoT telemetry)</li>
                        <li>Which apps are running in the background (update checks, sync services)</li>
                        <li>Whether any devices are using unexpected DNS servers</li>
                    </ul>
                    <p>If a device is using a DNS server that is not your router or ISP, it might be configured for a third-party DNS (Cloudflare, Google) or it could be bypassing network-level DNS filtering.</p>
                `,
            },
            {
                title: 'Tier 4 Complete',
                content: `
                    <p>You are now a DNS Inspector:</p>
                    <ul>
                        <li>How DNS works and why it is critical for security</li>
                        <li>The difference between plaintext and encrypted DNS</li>
                        <li>Reading DNS query logs for insights</li>
                        <li>Detecting suspicious domains (DGA, tunneling)</li>
                        <li>Understanding what DNS reveals about network activity</li>
                    </ul>
                    <p>For the final tier, you will explore the full <strong>security analysis</strong> capabilities: protocol inspection, insecure service detection, and the Suricata rule engine.</p>
                    <p>Click <strong>Complete</strong> to unlock Security and Rules.</p>
                `,
            },
        ],
    },
    {
        id: 5,
        name: 'Security Engineer',
        icon: '\u{1F6E1}',
        pages: ['dashboard', 'traffic', 'alerts', 'connections', 'devices', 'dns', 'security', 'rules'],
        dashboardFeatures: ['stat-uptime', 'stat-device', 'stat-total-alerts', 'stat-unacked', 'stat-rules', 'traffic-chart', 'protocol-chart', 'recent-alerts'],
        tutorial: [
            {
                title: 'The Full Security Picture',
                content: `
                    <p>You have reached the final tier. You now have access to every feature in the monitor. This tier covers the advanced security analysis tools.</p>
                    <p>The <strong>Security</strong> page shows protocol-level security events, and the <strong>Rules</strong> page lets you inspect the detection rules that power the alert engine.</p>
                    <p>By the end of this tutorial, you will understand the complete security monitoring lifecycle.</p>
                `,
            },
            {
                title: 'Insecure Protocols',
                content: `
                    <p>Many older protocols transmit data in <strong>plain text</strong>, meaning anyone on the network can read the contents:</p>
                    <ul>
                        <li><strong>HTTP</strong> (port 80) -- unencrypted web traffic. Passwords, form data, and page content are visible.</li>
                        <li><strong>FTP</strong> (port 21) -- unencrypted file transfer. Credentials are sent in plain text.</li>
                        <li><strong>Telnet</strong> (port 23) -- unencrypted remote access. Everything including passwords is readable.</li>
                        <li><strong>SMTP without TLS</strong> (port 25) -- unencrypted email transmission.</li>
                    </ul>
                    <p>The Security page flags any insecure protocol usage on your network. In 2024+, any device using these protocols is a risk.</p>
                    <div class="edu-warn">If you see HTTP traffic (not HTTPS) carrying login forms, the credentials are being sent in plain text that any network observer can read.</div>
                `,
                highlight: '[data-page="security"]',
            },
            {
                title: 'TLS Version Analysis',
                content: `
                    <p>Even encrypted connections can use outdated, vulnerable versions of TLS:</p>
                    <ul>
                        <li><strong>TLS 1.0 / 1.1</strong> -- deprecated, known vulnerabilities (BEAST, POODLE). Should not be used.</li>
                        <li><strong>TLS 1.2</strong> -- still secure with proper cipher suites. Most common today.</li>
                        <li><strong>TLS 1.3</strong> -- latest, fastest, most secure. Removes legacy cipher suites entirely.</li>
                    </ul>
                    <p>The monitor can detect TLS versions from the ClientHello message at the start of a TLS handshake. Old devices or misconfigured servers may still use TLS 1.0/1.1.</p>
                `,
            },
            {
                title: 'Understanding Suricata Rules',
                content: `
                    <p>The detection engine uses <strong>Suricata-format rules</strong>. Each rule follows this pattern:</p>
                    <p><code>action protocol src_ip src_port -> dst_ip dst_port (options)</code></p>
                    <p>Example:</p>
                    <p><code>alert http any any -> any any (msg:"SQL Injection Attempt"; content:"UNION SELECT"; sid:1001;)</code></p>
                    <p>This rule says: generate an alert for any HTTP traffic containing the text "UNION SELECT" (a SQL injection technique).</p>
                `,
            },
            {
                title: 'Rule Metadata',
                content: `
                    <p>Navigate to the <strong>Rules</strong> page to see all loaded rules. Each rule includes metadata:</p>
                    <ul>
                        <li><strong>SID</strong> (Signature ID) -- unique identifier for the rule</li>
                        <li><strong>msg</strong> -- human-readable description of what the rule detects</li>
                        <li><strong>classtype</strong> -- category of threat (e.g. "web-application-attack", "trojan-activity")</li>
                        <li><strong>priority</strong> -- 1 (highest) to 4 (lowest) urgency</li>
                        <li><strong>protocol</strong> -- which protocol the rule inspects</li>
                    </ul>
                    <p>You can add your own rules by placing <code>.rules</code> files in the rules directory and reloading.</p>
                    <div class="edu-tip">The Rules page has a reload button that hot-reloads rules without restarting the monitor. Use this when adding or editing rules.</div>
                `,
                highlight: '[data-page="rules"]',
            },
            {
                title: 'The Security Monitoring Lifecycle',
                content: `
                    <p>Professional security monitoring follows a continuous cycle:</p>
                    <ul>
                        <li><strong>1. Detect</strong> -- the monitor captures traffic and rules generate alerts</li>
                        <li><strong>2. Analyse</strong> -- you review alerts, check connections, and investigate context</li>
                        <li><strong>3. Triage</strong> -- determine if it is a true positive, false positive, or expected behaviour</li>
                        <li><strong>4. Respond</strong> -- take action: block an IP, update a rule, patch a device, or acknowledge as benign</li>
                        <li><strong>5. Improve</strong> -- tune rules to reduce false positives, add new rules for new threats</li>
                    </ul>
                    <p>This cycle never stops. Threats evolve, and so must your monitoring.</p>
                `,
            },
            {
                title: 'Building Your Security Baseline',
                content: `
                    <p>Now that all features are active, spend time observing your network to establish a <strong>baseline</strong> -- what normal looks like:</p>
                    <ul>
                        <li>Which devices are always on your network?</li>
                        <li>What is normal traffic volume at different times?</li>
                        <li>Which DNS domains are queried regularly?</li>
                        <li>What protocols do your devices typically use?</li>
                        <li>Which foreign countries do you normally connect to?</li>
                    </ul>
                    <p>Once you know what is normal, anything <em>abnormal</em> stands out immediately. This is the foundation of effective security monitoring.</p>
                    <div class="edu-tip">Consider reviewing your dashboard daily for the first week. You will be surprised how quickly you learn the rhythm of your network.</div>
                `,
            },
            {
                title: 'Graduation: Full Spectrum Security',
                content: `
                    <p>Congratulations! You have completed all five tiers of the Network Security Monitor education programme.</p>
                    <p><strong>You now understand:</strong></p>
                    <ul>
                        <li>Network fundamentals: packets, protocols, ports, IP addresses</li>
                        <li>Alert detection and triage: severity, port scans, acknowledgement</li>
                        <li>Connection tracking: flows, states, GeoIP, device discovery</li>
                        <li>DNS analysis: queries, encryption, suspicious domain detection</li>
                        <li>Security engineering: insecure protocols, TLS, rule syntax, monitoring lifecycle</li>
                    </ul>
                    <p>All monitoring features are now permanently unlocked. Keep watching, keep learning, and keep your network safe.</p>
                `,
            },
        ],
    },
];

// All pages mapped to their minimum required tier
const PAGE_TIER_MAP = {};
TIERS.forEach(tier => {
    tier.pages.forEach(page => {
        if (!(page in PAGE_TIER_MAP)) {
            PAGE_TIER_MAP[page] = tier.id;
        }
    });
});

// Tier names for display
const TIER_NAMES = {};
TIERS.forEach(t => { TIER_NAMES[t.id] = t.name; });

const STORAGE_KEY = 'nsm_education';

const Education = {
    state: null,
    _currentTutorial: null,  // { tier, step }
    _highlightEl: null,

    // --- Initialisation ---

    init() {
        this.state = this._loadState();
        this.applyVisibility();
        this.renderTierIndicator();
        this.renderProgressBar();
        if (this.state.firstVisit) {
            this.showWelcome();
        }
    },

    _loadState() {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed.version === 1) return parsed;
            }
        } catch (e) { /* ignore */ }
        return { version: 1, completedTiers: [], currentStep: null, firstVisit: true, startedAt: null };
    },

    _saveState() {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(this.state));
    },

    // --- Tier queries ---

    getCurrentTier() {
        const completed = this.state.completedTiers;
        if (completed.length === 0) return 1;
        const maxCompleted = Math.max(...completed);
        return Math.min(maxCompleted + 1, TIERS.length);
    },

    isTierCompleted(tierNum) {
        return this.state.completedTiers.includes(tierNum);
    },

    isTierUnlocked(tierNum) {
        return tierNum <= this.getCurrentTier();
    },

    isPageUnlocked(page) {
        if (!PAGE_TIER_MAP[page]) return true;
        return this.isTierUnlocked(PAGE_TIER_MAP[page]);
    },

    isAllComplete() {
        return this.state.completedTiers.length >= TIERS.length;
    },

    // --- Visibility ---

    applyVisibility() {
        document.querySelectorAll('.nav-link[data-page]').forEach(link => {
            const page = link.dataset.page;
            if (this.isPageUnlocked(page)) {
                link.classList.remove('locked');
            } else {
                link.classList.add('locked');
            }
        });
    },

    applyDashboardVisibility() {
        const currentTier = this.getCurrentTier();
        const tier = TIERS.find(t => t.id === currentTier) || TIERS[TIERS.length - 1];

        // Determine which dashboard features should be visible
        // Use the highest unlocked tier's features (or current tier if in progress)
        let visibleFeatures = [];
        for (const t of TIERS) {
            if (this.isTierCompleted(t.id) || t.id === currentTier) {
                visibleFeatures = t.dashboardFeatures;
            }
        }

        // Stat cards
        const statsGrid = document.getElementById('stats-cards');
        if (statsGrid) {
            const cards = statsGrid.querySelectorAll('.stat-card');
            cards.forEach(card => {
                const valueEl = card.querySelector('.value');
                if (!valueEl) return;
                const id = valueEl.id;
                // Map value element IDs to feature keys
                const featureMap = {
                    'stat-uptime': 'stat-uptime',
                    'stat-total-alerts': 'stat-total-alerts',
                    'stat-unacked': 'stat-unacked',
                    'stat-rules': 'stat-rules',
                    'stat-device': 'stat-device',
                };
                const featureKey = featureMap[id];
                if (featureKey && !visibleFeatures.includes(featureKey)) {
                    card.classList.add('feature-hidden');
                } else {
                    card.classList.remove('feature-hidden');
                }
            });
        }

        // Chart grid (traffic chart + protocol chart)
        const chartGrid = document.querySelector('#page-dashboard .chart-grid');
        if (chartGrid) {
            const chartCards = chartGrid.querySelectorAll('.chart-card');
            // First chart card = traffic chart, second = protocol chart
            if (chartCards[0]) {
                if (!visibleFeatures.includes('traffic-chart')) {
                    chartCards[0].classList.add('feature-hidden');
                } else {
                    chartCards[0].classList.remove('feature-hidden');
                }
            }
            if (chartCards[1]) {
                if (!visibleFeatures.includes('protocol-chart')) {
                    chartCards[1].classList.add('feature-hidden');
                } else {
                    chartCards[1].classList.remove('feature-hidden');
                }
            }
        }

        // Recent alerts table card
        const alertsCard = document.querySelector('#page-dashboard .table-card');
        if (alertsCard) {
            if (!visibleFeatures.includes('recent-alerts')) {
                alertsCard.classList.add('feature-hidden');
            } else {
                alertsCard.classList.remove('feature-hidden');
            }
        }
    },

    // --- Welcome overlay ---

    showWelcome() {
        const overlay = document.getElementById('welcome-overlay');
        if (!overlay) return;
        overlay.classList.remove('hidden');
        overlay.innerHTML = `
            <div class="welcome-card">
                <span class="welcome-icon">\u{1F6E1}</span>
                <h1>Network Security Monitor</h1>
                <p>Welcome! This tool monitors your network in real time, detecting threats and helping you understand every packet that flows through your connection.</p>
                <p>The monitor will guide you through each feature step by step, starting with the basics. By the end, you will understand exactly what every part of this tool does and why it matters.</p>
                <div class="welcome-actions">
                    <button class="welcome-btn begin" onclick="Education.dismissWelcome(false)">Begin Learning</button>
                    <button class="welcome-btn skip" onclick="Education.dismissWelcome(true)">Skip Tutorials</button>
                </div>
            </div>
        `;
    },

    dismissWelcome(skipAll) {
        const overlay = document.getElementById('welcome-overlay');
        if (overlay) overlay.classList.add('hidden');

        this.state.firstVisit = false;
        this.state.startedAt = new Date().toISOString();

        if (skipAll) {
            this.state.completedTiers = TIERS.map(t => t.id);
        }

        this._saveState();
        this.applyVisibility();
        this.applyDashboardVisibility();
        this.renderTierIndicator();
        this.renderProgressBar();

        if (!skipAll) {
            // Auto-open Tier 1 tutorial
            setTimeout(() => this.openTutorial(1), 600);
        }
    },

    // --- Tutorial panel ---

    openTutorial(tierNum) {
        const tier = TIERS.find(t => t.id === tierNum);
        if (!tier) return;

        // Resume from saved step if applicable
        let startStep = 0;
        if (this.state.currentStep && this.state.currentStep.tier === tierNum) {
            startStep = this.state.currentStep.step;
        }

        this._currentTutorial = { tier: tierNum, step: startStep };
        this._renderPanel(tier);
        this.renderStep(tierNum, startStep);

        const panel = document.getElementById('tutorial-panel');
        if (panel) {
            requestAnimationFrame(() => panel.classList.add('open'));
        }
    },

    closeTutorial() {
        // Save position
        if (this._currentTutorial) {
            this.state.currentStep = { ...this._currentTutorial };
            this._saveState();
        }

        this._clearHighlight();
        const panel = document.getElementById('tutorial-panel');
        if (panel) panel.classList.remove('open');
        this._currentTutorial = null;
    },

    _renderPanel(tier) {
        const panel = document.getElementById('tutorial-panel');
        if (!panel) return;

        panel.innerHTML = `
            <div class="tutorial-header">
                <h2>${tier.icon} ${tier.name}</h2>
                <button class="tutorial-close" onclick="Education.closeTutorial()">&times;</button>
            </div>
            <div class="tutorial-body" id="tutorial-body"></div>
            <div class="tutorial-footer">
                <div class="tutorial-dots" id="tutorial-dots"></div>
                <div class="tutorial-buttons" id="tutorial-buttons"></div>
            </div>
        `;
    },

    renderStep(tierNum, stepIdx) {
        const tier = TIERS.find(t => t.id === tierNum);
        if (!tier || !tier.tutorial[stepIdx]) return;

        const step = tier.tutorial[stepIdx];
        const totalSteps = tier.tutorial.length;
        const isLast = stepIdx === totalSteps - 1;
        const isFirst = stepIdx === 0;

        this._currentTutorial = { tier: tierNum, step: stepIdx };

        // Save position
        this.state.currentStep = { tier: tierNum, step: stepIdx };
        this._saveState();

        // Render body
        const body = document.getElementById('tutorial-body');
        if (body) {
            body.innerHTML = `
                <div class="tutorial-step-title">${step.title}</div>
                <div class="tutorial-step-content">${step.content}</div>
            `;
            body.scrollTop = 0;
        }

        // Render dots
        const dots = document.getElementById('tutorial-dots');
        if (dots) {
            dots.innerHTML = Array.from({ length: totalSteps }, (_, i) => {
                const cls = i === stepIdx ? 'active' : (i < stepIdx ? 'done' : '');
                return `<span class="tutorial-dot ${cls}"></span>`;
            }).join('');
        }

        // Render buttons
        const buttons = document.getElementById('tutorial-buttons');
        if (buttons) {
            let html = '';
            if (!isFirst) {
                html += `<button class="tutorial-btn" onclick="Education.prevStep()">Previous</button>`;
            }
            if (isLast) {
                const alreadyDone = this.isTierCompleted(tierNum);
                if (alreadyDone) {
                    html += `<button class="tutorial-btn" onclick="Education.closeTutorial()">Close</button>`;
                } else {
                    html += `<button class="tutorial-btn complete" onclick="Education.completeTutorial(${tierNum})">Complete</button>`;
                }
            } else {
                html += `<button class="tutorial-btn primary" onclick="Education.nextStep()">Next</button>`;
            }
            buttons.innerHTML = html;
        }

        // Highlight
        this._clearHighlight();
        if (step.highlight) {
            const el = document.querySelector(step.highlight);
            if (el) {
                el.classList.add('highlight-pulse');
                this._highlightEl = el;
            }
        }
    },

    nextStep() {
        if (!this._currentTutorial) return;
        const { tier, step } = this._currentTutorial;
        const tierObj = TIERS.find(t => t.id === tier);
        if (tierObj && step < tierObj.tutorial.length - 1) {
            this.renderStep(tier, step + 1);
        }
    },

    prevStep() {
        if (!this._currentTutorial) return;
        const { tier, step } = this._currentTutorial;
        if (step > 0) {
            this.renderStep(tier, step - 1);
        }
    },

    completeTutorial(tierNum) {
        if (!this.state.completedTiers.includes(tierNum)) {
            this.state.completedTiers.push(tierNum);
        }
        this.state.currentStep = null;
        this._saveState();

        this._clearHighlight();
        const panel = document.getElementById('tutorial-panel');
        if (panel) panel.classList.remove('open');
        this._currentTutorial = null;

        // Show level-up toast
        this._showLevelUp(tierNum);

        // Apply new visibility
        this.applyVisibility();
        this.applyDashboardVisibility();
        this.renderTierIndicator();
        this.renderProgressBar();

        // Animate newly unlocked nav links
        const nextTier = TIERS.find(t => t.id === tierNum + 1);
        if (nextTier) {
            nextTier.pages.forEach(page => {
                const link = document.querySelector(`.nav-link[data-page="${page}"]`);
                if (link && !link.classList.contains('tier-new')) {
                    link.classList.add('tier-new');
                    setTimeout(() => link.classList.remove('tier-new'), 6000);
                }
            });
        }
    },

    _showLevelUp(completedTier) {
        const nextTier = TIERS.find(t => t.id === completedTier + 1);
        const msg = nextTier
            ? `You unlocked: ${nextTier.icon} ${nextTier.name}`
            : 'All features unlocked! You are a Security Engineer.';

        const toast = document.createElement('div');
        toast.className = 'level-up-toast';
        toast.innerHTML = `
            <div class="toast-title">Level Up!</div>
            <div class="toast-msg">${msg}</div>
        `;
        document.body.appendChild(toast);
        setTimeout(() => toast.remove(), 4500);
    },

    _clearHighlight() {
        if (this._highlightEl) {
            this._highlightEl.classList.remove('highlight-pulse');
            this._highlightEl = null;
        }
    },

    // --- Locked page message ---

    showLockedMessage(page) {
        const requiredTier = PAGE_TIER_MAP[page];
        const tierObj = TIERS.find(t => t.id === requiredTier);
        if (!tierObj) return;

        // Find what needs to be completed first
        const currentTier = this.getCurrentTier();
        const currentTierObj = TIERS.find(t => t.id === currentTier);
        const prevTierName = currentTierObj ? currentTierObj.name : '';

        // Show in the page area
        const pageEl = document.getElementById(`page-${page}`);
        if (pageEl) {
            // Temporarily show it
            document.querySelectorAll('.page').forEach(p => p.classList.add('hidden'));
            pageEl.classList.remove('hidden');
            pageEl.innerHTML = `
                <div class="locked-overlay">
                    <div class="locked-icon">\u{1F512}</div>
                    <h2>${tierObj.icon} ${tierObj.name} -- Tier ${tierObj.id}</h2>
                    <p>Complete the "${prevTierName}" tutorial to unlock this feature.</p>
                    <button class="btn btn-primary" onclick="Education.openTutorial(${currentTier}); navigateTo('dashboard');">
                        Open Current Tutorial
                    </button>
                </div>
            `;
        }
    },

    // --- Sidebar indicators ---

    renderTierIndicator() {
        const el = document.getElementById('tier-indicator');
        if (!el) return;

        if (this.isAllComplete()) {
            el.innerHTML = `
                <div class="tier-name">\u{1F6E1} Security Engineer</div>
                <div>All features unlocked</div>
            `;
            return;
        }

        const currentTier = this.getCurrentTier();
        const tierObj = TIERS.find(t => t.id === currentTier);
        if (!tierObj) return;

        const hasStarted = this.state.currentStep && this.state.currentStep.tier === currentTier;
        const btnLabel = hasStarted ? 'Continue Tutorial' : 'Start Tutorial';

        el.innerHTML = `
            <div class="tier-name">${tierObj.icon} Tier ${tierObj.id}: ${tierObj.name}</div>
            <button class="tier-btn" onclick="Education.openTutorial(${currentTier})">${btnLabel}</button>
        `;
    },

    renderProgressBar() {
        // Add progress bar to sidebar footer
        let progressEl = document.getElementById('tier-progress');
        if (!progressEl) {
            const footer = document.querySelector('.sidebar-footer');
            if (!footer) return;
            progressEl = document.createElement('div');
            progressEl.id = 'tier-progress';
            progressEl.className = 'tier-progress';
            footer.appendChild(progressEl);
        }

        const completed = this.state.completedTiers.length;
        const total = TIERS.length;
        const pct = Math.round((completed / total) * 100);

        progressEl.innerHTML = `
            <div class="tier-progress-label">
                <span>Progress</span>
                <span>${completed}/${total} tiers</span>
            </div>
            <div class="tier-progress-bar">
                <div class="tier-progress-fill" style="width:${pct}%"></div>
            </div>
        `;
    },

    // --- Utility / escape hatches ---

    skipAll() {
        this.state.completedTiers = TIERS.map(t => t.id);
        this.state.firstVisit = false;
        this.state.currentStep = null;
        this._saveState();
        this.applyVisibility();
        this.applyDashboardVisibility();
        this.renderTierIndicator();
        this.renderProgressBar();
        console.log('Education: all tiers unlocked.');
    },

    resetProgress() {
        localStorage.removeItem(STORAGE_KEY);
        this.state = this._loadState();
        this._saveState();
        this.applyVisibility();
        this.applyDashboardVisibility();
        this.renderTierIndicator();
        this.renderProgressBar();
        console.log('Education: progress reset. Reload the page for the full first-visit experience.');
    },
};
