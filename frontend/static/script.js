const API_BASE_URL = 'http://localhost:5000';

async function scanWiFi() {
    console.log("Starting WiFi scan...");
    try {
        const response = await fetch(`${API_BASE_URL}/api/scan`);
        const data = await response.json();
        
        if (data.status === "success") {
            console.log("Scan complete:", data.networks);
            displayResults(data.networks);
        } else {
            console.error("Scan failed:", data.message);
        }
    } catch (error) {
        console.error("Error connecting to backend:", error);
    }
}

function displayResults(networks) {
    // This is a placeholder for actual UI updates
    const alertCount = networks.filter(n => n.risk_label !== 'Safe').length;
    console.log(`Detected ${networks.length} networks, ${alertCount} threats found.`);
}

// Automatically scan on load if needed
// window.addEventListener('DOMContentLoaded', scanWiFi);

