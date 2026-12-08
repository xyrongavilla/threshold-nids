"use strict";

// ==========================================
// NETSHIELD - NIDS DASHBOARD
// Flask Backend API Configuration
// ==========================================

const API = {
    status: "/api/status",
    traffic: "/api/traffic",
    liveTraffic: "/api/traffic/live",
    securityEvents: "/api/security-events",
    whitelist: "/api/whitelist",
    blocklist: "/api/blocklist",
    securitySummary: "/api/reports/security-summary",
    mitigationBreakdown: "/api/reports/mitigation-breakdown"
};

// ==========================================
// UTILITY FUNCTIONS
// ==========================================

function element(id) {
    return document.getElementById(id);
}

function setText(id, value) {
    const target = element(id);

    if (target) {
        target.textContent = value == null ? "--" : String(value);
    }
}

async function getJSON(url) {
    const response = await fetch(url, {
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error(url + ": HTTP " + response.status);
    }

    return await response.json();
}

function renderTable(tableId, rows, columns) {
    const table = element(tableId);

    if (!table) {
        return;
    }

    table.replaceChildren();

    if (!Array.isArray(rows) || rows.length === 0) {
        const row = document.createElement("tr");
        row.className = "empty-row";

        const cell = document.createElement("td");
        cell.colSpan = columns.length;
        cell.textContent = "No records available.";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    rows.forEach(function (record) {
        const row = document.createElement("tr");

        columns.forEach(function (key) {
            const cell = document.createElement("td");
            const value = record[key];

            cell.textContent =
                value == null ? "-" : String(value);

            row.appendChild(cell);
        });

        table.appendChild(row);
    });
}

// ==========================================
// SYSTEM STATUS
// ==========================================

async function updateSystemStatus() {
    try {
        const data = await getJSON(API.status);

        setText(
            "system-status",
            data.status == null ? "Unknown" : data.status
        );

        setText(
            "threshold",
            data.threshold_pps == null
                ? "--"
                : data.threshold_pps
        );

        let mode = "Unknown";

        if (data.mitigation_mode === "simulation_only") {
            mode = "Simulation Only";
        } else if (data.mitigation_mode) {
            mode = data.mitigation_mode;
        }

        setText(
            "mitigation-mode",
            "Mitigation Mode: " + mode
        );

        let firewallStatus = "Check Configuration";

        if (data.firewall_execution_enabled === false) {
            firewallStatus = "Disabled";
        } else if (
            data.firewall_implementation === "not_implemented"
        ) {
            firewallStatus = "Not Implemented";
        }

        setText(
            "firewall-status",
            "Firewall Execution: " + firewallStatus
        );

    } catch (error) {
        console.error("System status error:", error);

        setText("system-status", "Connection Error");
        setText("threshold", "--");
        setText("mitigation-mode", "Unable to load");
        setText("firewall-status", "Unable to load");
    }
}

// ==========================================
// RECENT TRAFFIC RECORDS
// ==========================================

async function updateTrafficTable() {
    try {
        const records = await getJSON(API.traffic);

        renderTable(
            "traffic-table",
            records,
            [
                "source_ip",
                "protocol",
                "pps",
                "status"
            ]
        );

    } catch (error) {
        console.error("Traffic table error:", error);
    }
}

// ==========================================
// LIVE NETWORK TRAFFIC
// ==========================================

async function updateLiveTraffic() {
    try {
        const records = await getJSON(API.liveTraffic);

        renderTable(
            "live-traffic-table",
            records,
            [
                "source_ip",
                "pps",
                "status"
            ]
        );

    } catch (error) {
        console.error("Live traffic error:", error);
    }
}

// ==========================================
// START / STOP MONITORING
// ==========================================

async function controlMonitoring(action) {
    const message = element("monitor-message");
    const startButton = element("start-monitoring");
    const stopButton = element("stop-monitoring");

    if (message) {
        message.textContent = "Processing request...";
    }

    if (startButton) {
        startButton.disabled = true;
    }

    if (stopButton) {
        stopButton.disabled = true;
    }

    try {
        const response = await fetch(
            "/api/monitor/" + action,
            {
                method: "POST"
            }
        );

        let data = {};

        try {
            data = await response.json();
        } catch (parseError) {
            console.warn(
                "Monitoring response was not JSON:",
                parseError
            );
        }

        if (!response.ok) {
            throw new Error(
                data.error || ("HTTP " + response.status)
            );
        }

        if (message) {
            message.textContent =
                data.message || "Request completed.";
        }

        await updateSystemStatus();

    } catch (error) {
        console.error("Monitoring error:", error);

        if (message) {
            message.textContent =
                "Error: " + error.message;
        }

    } finally {
        if (startButton) {
            startButton.disabled = false;
        }

        if (stopButton) {
            stopButton.disabled = false;
        }
    }
}

// ==========================================
// SECURITY EVENT LOGS
// ==========================================

async function updateSecurityEvents() {
    try {
        const events = await getJSON(API.securityEvents);

        renderTable(
            "security-events-table",
            events,
            [
                "timestamp",
                "source_ip",
                "event_type",
                "pps",
                "threshold_pps",
                "action"
            ]
        );

    } catch (error) {
        console.error("Security events error:", error);
    }
}

// ==========================================
// IP WHITELIST AND BLOCKLIST
// ==========================================

async function updateIPLists() {
    try {
        const responses = await Promise.all([
            getJSON(API.whitelist),
            getJSON(API.blocklist)
        ]);

        const whitelistData = responses[0];
        const blocklistData = responses[1];

        // Whitelist
        const whitelistIPs =
            whitelistData.whitelisted_ips || [];

        const whitelistRows = whitelistIPs.map(
            function (ip) {
                return {
                    ip_address: ip,
                    status: "Protected"
                };
            }
        );

        renderTable(
            "whitelist-table",
            whitelistRows,
            [
                "ip_address",
                "status"
            ]
        );

        // Simulated blocklist
        const blockedIPs =
            blocklistData.simulated_blocked_ips || {};

        const blockRows = Object.entries(blockedIPs).map(
            function (entry) {
                const ip = entry[0];
                const info = entry[1] || {};

                return {
                    ip_address: ip,
                    reason:
                        info.reason == null
                            ? "-"
                            : info.reason,
                    timestamp:
                        info.timestamp == null
                            ? "-"
                            : info.timestamp
                };
            }
        );

        renderTable(
            "blocklist-table",
            blockRows,
            [
                "ip_address",
                "reason",
                "timestamp"
            ]
        );

    } catch (error) {
        console.error("IP management error:", error);
    }
}

// ==========================================
// SECURITY REPORT SUMMARY
// ==========================================

async function updateSecurityReport() {
    try {
        const data = await getJSON(API.securitySummary);

        const counts = data.event_counts || {};

        setText(
            "report-threshold",
            counts.THRESHOLD_EXCEEDED == null
                ? 0
                : counts.THRESHOLD_EXCEEDED
        );

        setText(
            "report-mitigation",
            counts.MITIGATION_ATTEMPT == null
                ? 0
                : counts.MITIGATION_ATTEMPT
        );

        setText(
            "report-total",
            data.total_events == null
                ? 0
                : data.total_events
        );

        drawSecurityEventsChart(counts);

    } catch (error) {
        console.error("Security report error:", error);

        setText("report-threshold", "Error");
        setText("report-mitigation", "Error");
        setText("report-total", "Error");
    }
}

// ==========================================
// SECURITY EVENT DISTRIBUTION CHART
// ==========================================

function drawSecurityEventsChart(counts) {
    const canvas = document.getElementById(
        "security-events-chart"
    );

    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    if (!ctx) return;

    // Convert existing backend counts into chart data.
    const entries = Object.entries(counts || {})
        .map(function (entry) {
            return {
                label: entry[0].replace(/_/g, " "),
                value: Math.max(0, Number(entry[1]) || 0)
            };
        })
        .sort(function (a, b) {
            return b.value - a.value;
        });

    const width = canvas.width;
    const rowHeight = 64;
    const top = 25;
    const bottom = 28;

    canvas.height = Math.max(
        260,
        top + entries.length * rowHeight + bottom
    );

    const height = canvas.height;

    ctx.clearRect(0, 0, width, height);

    // Rounded rectangle helper.
    function roundedBar(x, y, w, h, radius, color) {
        if (w <= 0 || h <= 0) return;

        const r = Math.min(radius, w / 2, h / 2);

        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y);
        ctx.quadraticCurveTo(
            x + w, y,
            x + w, y + r
        );
        ctx.lineTo(x + w, y + h - r);
        ctx.quadraticCurveTo(
            x + w, y + h,
            x + w - r, y + h
        );
        ctx.lineTo(x + r, y + h);
        ctx.quadraticCurveTo(
            x, y + h,
            x, y + h - r
        );
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(
            x, y,
            x + r, y
        );
        ctx.closePath();

        ctx.fillStyle = color;
        ctx.fill();
    }

    if (entries.length === 0) {
        ctx.fillStyle = "#64748B";
        ctx.font = "14px Segoe UI, Arial";
        ctx.fillText(
            "No security events recorded.",
            20,
            50
        );
        return;
    }

    const palette = {
        THRESHOLD_EXCEEDED: "#0B1957",
        MITIGATION_ATTEMPT: "#9ECCFA",
        FIREWALL_VERIFICATION: "#6678AB",
        TEST_ALERT: "#C5B49C"
    };

    const fallbackColors = [
        "#0B1957",
        "#9ECCFA",
        "#6678AB",
        "#C5B49C"
    ];

    const maxValue = Math.max(
        1,
        ...entries.map(function (item) {
            return item.value;
        })
    );

    // Progress bar dimensions.
    const left = 20;
    const right = 45;
    const barWidth = width - left - right;
    const barHeight = 15;

    entries.forEach(function (item, index) {
        const y = top + index * rowHeight;

        // Event name.
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.font = "600 13px Segoe UI, Arial";
        ctx.fillStyle = "#34415F";

        ctx.fillText(
            item.label,
            left,
            y
        );

        // Event count.
        ctx.textAlign = "right";
        ctx.font = "bold 14px Segoe UI, Arial";
        ctx.fillStyle = "#0B1957";

        ctx.fillText(
            String(item.value),
            width - right,
            y
        );

        // Background progress track.
        const barY = y + 16;

        roundedBar(
            left,
            barY,
            barWidth,
            barHeight,
            barHeight / 2,
            "#EEF0F4"
        );

        // Use semantic event colors.
        const eventKey = item.label.replace(/ /g, "_");
        const color =
            palette[eventKey] ||
            fallbackColors[index % fallbackColors.length];

        // Actual value relative to the highest count.
        const fillWidth =
            (item.value / maxValue) * barWidth;

        roundedBar(
            left,
            barY,
            fillWidth,
            barHeight,
            barHeight / 2,
            color
        );
    });
}

// ==========================================
// MITIGATION VERIFICATION SUMMARY
// ==========================================

async function updateMitigationBreakdown() {
    try {
        const data = await getJSON(
            API.mitigationBreakdown
        );

        setText(
            "breakdown-detection",
            data.detection_events == null
                ? 0
                : data.detection_events
        );

        setText(
            "breakdown-simulation",
            data.simulated_mitigation_attempts == null
                ? 0
                : data.simulated_mitigation_attempts
        );

        setText(
            "breakdown-verification",
            data.firewall_verification_events == null
                ? 0
                : data.firewall_verification_events
        );

        setText(
            "breakdown-mode",
            data.mitigation_mode == null
                ? "Unknown"
                : data.mitigation_mode
        );

        const verified =
            data.actual_firewall_blocks_verified;

        setText(
            "breakdown-actual",
            verified == null
                ? "Not verified"
                : verified
        );

        setText(
            "breakdown-note",
            data.note ||
            "Counts may include controlled development tests."
        );

    } catch (error) {
        console.error(
            "Mitigation verification error:",
            error
        );

        setText("breakdown-mode", "Unable to load");
        setText("breakdown-actual", "Not verified");
    }
}

// ==========================================
// SIDEBAR NAVIGATION
// ==========================================

function setupNavigation() {
    const links = document.querySelectorAll(
        ".sidebar-nav .nav-link"
    );

    links.forEach(function (link) {
        link.addEventListener("click", function () {
            links.forEach(function (item) {
                item.classList.remove("active");
            });

            link.classList.add("active");
        });
    });
}

// ==========================================
// INITIALIZE DASHBOARD
// ==========================================

function initializeDashboard() {
    setupNavigation();

    const startButton = element("start-monitoring");
    const stopButton = element("stop-monitoring");

    if (startButton) {
        startButton.addEventListener(
            "click",
            function () {
                controlMonitoring("start");
            }
        );
    }

    if (stopButton) {
        stopButton.addEventListener(
            "click",
            function () {
                controlMonitoring("stop");
            }
        );
    }

    // Initial API requests
    updateSystemStatus();
    updateTrafficTable();
    updateLiveTraffic();
    updateSecurityEvents();
    updateIPLists();
    updateSecurityReport();
    updateMitigationBreakdown();

    // Automatic data refresh
    setInterval(updateSystemStatus, 5000);
    setInterval(updateTrafficTable, 5000);
    setInterval(updateLiveTraffic, 2000);
    setInterval(updateSecurityEvents, 5000);
    setInterval(updateIPLists, 5000);
    setInterval(updateSecurityReport, 5000);
    setInterval(updateMitigationBreakdown, 5000);
}

// Start once the HTML is ready
if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        initializeDashboard
    );
} else {
    initializeDashboard();
}
// NETSHIELD PAGE SWITCH FIX
// Ensures that sidebar links show one page at a time.

(function () {
    "use strict";

    function installPageSwitching() {
        const pageIds = [
            "overview",
            "monitoring",
            "events",
            "ip-management",
            "reports",
            "verification",
            "system-info"
        ];

        const links = document.querySelectorAll(
            ".sidebar-nav a[href^='#']"
        );

        function showPage(requestedId) {
            const pageId = pageIds.includes(requestedId)
                ? requestedId
                : "overview";

            pageIds.forEach(function (id) {
                const page = document.getElementById(id);

                if (page) {
                    page.hidden = id !== pageId;
                    page.style.display =
                        id === pageId ? "block" : "none";
                }
            });

            links.forEach(function (link) {
                const isActive =
                    link.getAttribute("href") === "#" + pageId;

                link.classList.toggle("active", isActive);

                if (isActive) {
                    link.setAttribute("aria-current", "page");
                } else {
                    link.removeAttribute("aria-current");
                }
            });

            window.scrollTo(0, 0);
        }

        links.forEach(function (link) {
            link.addEventListener(
                "click",
                function (event) {
                    event.preventDefault();
                    event.stopImmediatePropagation();

                    const pageId =
                        link.getAttribute("href").substring(1);

                    history.pushState(null, "", "#" + pageId);
                    showPage(pageId);
                },
                true
            );
        });

        window.addEventListener("popstate", function () {
            showPage(
                window.location.hash.substring(1)
            );
        });

        showPage(
            window.location.hash.substring(1)
        );
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            installPageSwitching
        );
    } else {
        installPageSwitching();
    }
})();
