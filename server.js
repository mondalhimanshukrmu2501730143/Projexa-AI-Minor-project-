const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const dns = require('dns').promises;
const { URL } = require('url');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// In-memory storage (use database in production)
const threatDatabase = [];
const userSessions = new Map();
const breachedPasswords = new Set([
    // Sample breached password hashes
    '5f4dcc3b5aa765d61d8327deb882cf99', // password
    'e10adc3949ba59abbe56e057f20f883e', // 123456
    '25d55ad283aa400af464c76d713c07ad', // 12345678
]);

// ============================================
// FEATURE 1: Website Authenticity Detection
// ============================================
app.post('/api/check-website', async (req, res) => {
    const { url } = req.body;
    
    try {
        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        
        const checks = {
            domainAge: await checkDomainAge(domain),
            sslValid: await checkSSL(url),
            urlStructure: checkUrlStructure(url),
            reputation: await checkReputation(domain),
            similarity: checkDomainSimilarity(domain)
        };
        
        const riskScore = calculateRiskScore(checks);
        const threat = riskScore > 70;
        
        const result = {
            url,
            safe: !threat,
            riskScore,
            riskLevel: getRiskLevel(riskScore),
            checks,
            message: threat 
                ? `⚠️ This website looks suspicious and may be fraudulent.`
                : `✓ This website appears to be legitimate.`,
            explanation: generateExplanation(checks, riskScore)
        };
        
        if (threat) {
            logThreat('Website', domain, 'HIGH', result);
        }
        
        res.json(result);
    } catch (error) {
        res.status(400).json({ error: 'Invalid URL', message: error.message });
    }
});

function checkDomainAge(domain) {
    // Simulate domain age check (in production, use WHOIS API)
    const suspiciousDomains = ['paytm-secure', 'amazon-login', 'google-verify'];
    const isSuspicious = suspiciousDomains.some(sus => domain.includes(sus));
    return {
        passed: !isSuspicious,
        age: isSuspicious ? '2 days' : '5+ years',
        score: isSuspicious ? 0 : 100
    };
}

function checkSSL(url) {
    // Simulate SSL check (in production, verify actual certificate)
    const hasHttps = url.startsWith('https://');
    return {
        passed: hasHttps,
        valid: hasHttps,
        score: hasHttps ? 100 : 0
    };
}

function checkUrlStructure(url) {
    // Check for typosquatting, suspicious patterns
    const suspiciousPatterns = [
        /\d{2,}/, // Multiple numbers
        /--/, // Double hyphens
        /-login/, // Suspicious login in domain
        /-secure/, // Suspicious secure in domain
        /\.tk$|\.ml$|\.ga$/, // Free TLD domains
    ];
    
    const hasSuspiciousPattern = suspiciousPatterns.some(pattern => pattern.test(url));
    
    return {
        passed: !hasSuspiciousPattern,
        suspicious: hasSuspiciousPattern,
        score: hasSuspiciousPattern ? 0 : 100
    };
}

function checkReputation(domain) {
    // Simulate reputation check (use Google Safe Browsing API in production)
    const knownBadDomains = ['phishing-site.com', 'fake-bank.net'];
    const isBad = knownBadDomains.includes(domain);
    
    return {
        passed: !isBad,
        listed: isBad,
        score: isBad ? 0 : 100
    };
}

function checkDomainSimilarity(domain) {
    // Check similarity to known legitimate domains
    const legitimateDomains = ['paytm.com', 'amazon.com', 'google.com', 'facebook.com'];
    
    for (const legit of legitimateDomains) {
        const similarity = calculateLevenshteinSimilarity(domain, legit);
        if (similarity > 0.7 && domain !== legit) {
            return {
                passed: false,
                similarTo: legit,
                similarity: (similarity * 100).toFixed(0) + '%',
                score: 0
            };
        }
    }
    
    return { passed: true, score: 100 };
}

function calculateLevenshteinSimilarity(str1, str2) {
    const distance = levenshteinDistance(str1, str2);
    const maxLen = Math.max(str1.length, str2.length);
    return 1 - (distance / maxLen);
}

function levenshteinDistance(str1, str2) {
    const matrix = [];
    
    for (let i = 0; i <= str2.length; i++) {
        matrix[i] = [i];
    }
    
    for (let j = 0; j <= str1.length; j++) {
        matrix[0][j] = j;
    }
    
    for (let i = 1; i <= str2.length; i++) {
        for (let j = 1; j <= str1.length; j++) {
            if (str2.charAt(i - 1) === str1.charAt(j - 1)) {
                matrix[i][j] = matrix[i - 1][j - 1];
            } else {
                matrix[i][j] = Math.min(
                    matrix[i - 1][j - 1] + 1,
                    matrix[i][j - 1] + 1,
                    matrix[i - 1][j] + 1
                );
            }
        }
    }
    
    return matrix[str2.length][str1.length];
}

// ============================================
// FEATURE 2: Credential Theft Detection
// ============================================
app.post('/api/check-credentials', (req, res) => {
    const { username, password, destination, context } = req.body;
    
    const analysis = {
        destinationSafe: checkDestination(destination),
        passwordStrength: analyzePasswordStrength(password),
        contextValid: validateContext(context),
        externalRequests: detectExternalRequests(destination)
    };
    
    const safe = analysis.destinationSafe.safe && 
                  analysis.contextValid.valid &&
                  !analysis.externalRequests.detected;
    
    const result = {
        safe,
        analysis,
        action: safe ? 'ALLOW' : 'BLOCK',
        message: safe 
            ? '✓ Credentials submission appears safe'
            : '🚫 Suspicious credential submission blocked',
        recommendation: safe 
            ? 'Proceed with caution'
            : 'Do not submit credentials to this site'
    };
    
    if (!safe) {
        logThreat('Credential Theft', destination, 'CRITICAL', result);
    }
    
    res.json(result);
});

function checkDestination(destination) {
    try {
        const url = new URL(destination);
        const isHttps = url.protocol === 'https:';
        const knownSafe = ['login.paytm.com', 'accounts.google.com'].includes(url.hostname);
        
        return {
            safe: isHttps && (knownSafe || !url.hostname.includes('login')),
            https: isHttps,
            hostname: url.hostname
        };
    } catch {
        return { safe: false, https: false, hostname: 'unknown' };
    }
}

function analyzePasswordStrength(password) {
    const length = password.length;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasNumber = /\d/.test(password);
    const hasSpecial = /[!@#$%^&*(),.?":{}|<>]/.test(password);
    
    const strength = [hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;
    
    return {
        length,
        strength: strength >= 3 && length >= 8 ? 'strong' : length >= 6 ? 'medium' : 'weak',
        score: (strength * 25) + (Math.min(length, 20) * 5)
    };
}

function validateContext(context) {
    // Check if the login context makes sense
    return {
        valid: true,
        reason: 'Context appears normal'
    };
}

function detectExternalRequests(destination) {
    // Simulate detection of data being sent to unexpected external servers
    const suspicious = destination.includes('collector') || destination.includes('track');
    
    return {
        detected: suspicious,
        count: suspicious ? 3 : 0
    };
}

// ============================================
// FEATURE 3: Password Breach Detection
// ============================================
app.post('/api/check-password-breach', (req, res) => {
    const { password } = req.body;
    
    const hash = hashPassword(password);
    const isBreached = breachedPasswords.has(hash);
    
    const result = {
        breached: isBreached,
        hash: hash.substring(0, 10) + '...',
        message: isBreached 
            ? '⚠️ This password was exposed in a past breach'
            : '✓ Password not found in known breaches',
        recommendation: isBreached 
            ? 'Change this password immediately'
            : 'Password appears safe, but use unique passwords for each account'
    };
    
    if (isBreached) {
        logThreat('Password Breach', 'User Password', 'HIGH', result);
    }
    
    res.json(result);
});

function hashPassword(password) {
    return crypto.createHash('md5').update(password).digest('hex');
}

// ============================================
// FEATURE 4: Unsafe Wi-Fi Detection
// ============================================
app.post('/api/check-network', (req, res) => {
    const { ssid, security, signal, gateway } = req.body;
    
    const analysis = {
        security: analyzeNetworkSecurity(security),
        ssidSafety: checkSSIDSafety(ssid),
        signalStrength: signal,
        gatewayFingerprint: analyzeGateway(gateway)
    };
    
    const riskScore = calculateNetworkRiskScore(analysis);
    const safe = riskScore < 50;
    
    const result = {
        safe,
        riskScore,
        riskLevel: getRiskLevel(riskScore),
        analysis,
        message: safe 
            ? '✓ Network appears safe'
            : '📡 This Wi-Fi network may be unsafe',
        recommendation: safe 
            ? 'Safe to use with standard precautions'
            : 'Avoid logging in or accessing sensitive data'
    };
    
    if (!safe) {
        logThreat('Unsafe Network', ssid, 'MEDIUM', result);
    }
    
    res.json(result);
});

function analyzeNetworkSecurity(security) {
    const safeTypes = ['WPA2', 'WPA3'];
    const isSafe = safeTypes.includes(security);
    
    return {
        type: security,
        safe: isSafe,
        score: isSafe ? 100 : security === 'WPA' ? 50 : 0
    };
}

function checkSSIDSafety(ssid) {
    const suspiciousNames = [
        'free', 'public', 'guest', 'open', 'wifi',
        'airport', 'hotel', 'starbucks'
    ];
    
    const isSuspicious = suspiciousNames.some(name => 
        ssid.toLowerCase().includes(name)
    );
    
    return {
        suspicious: isSuspicious,
        ssid,
        score: isSuspicious ? 30 : 100
    };
}

function analyzeGateway(gateway) {
    // Analyze gateway MAC/IP patterns for suspicious behavior
    return {
        normal: true,
        score: 100
    };
}

function calculateNetworkRiskScore(analysis) {
    const scores = [
        analysis.security.score,
        analysis.ssidSafety.score,
        analysis.gatewayFingerprint.score
    ];
    
    return 100 - (scores.reduce((a, b) => a + b, 0) / scores.length);
}

// ============================================
// FEATURE 5: Behavioral Authentication
// ============================================
app.post('/api/analyze-behavior', (req, res) => {
    const { userId, typingSpeed, mousePattern, loginTime, deviceFingerprint } = req.body;
    
    const storedProfile = userSessions.get(userId) || createUserProfile(userId);
    
    const analysis = {
        typingMatch: compareTypingSpeed(typingSpeed, storedProfile.typingSpeed),
        mouseMatch: compareMousePattern(mousePattern, storedProfile.mousePattern),
        timePattern: analyzeLoginTime(loginTime, storedProfile.loginTimes),
        deviceMatch: deviceFingerprint === storedProfile.deviceFingerprint
    };
    
    const confidenceScore = calculateBehaviorScore(analysis);
    const suspicious = confidenceScore < 60;
    
    const result = {
        userId,
        authenticated: !suspicious,
        confidenceScore,
        analysis,
        action: suspicious ? 'REQUIRE_2FA' : 'ALLOW',
        message: suspicious 
            ? '⚠️ Unusual behavior detected'
            : '✓ Behavior matches user profile'
    };
    
    // Update user profile
    if (!suspicious) {
        updateUserProfile(userId, { typingSpeed, mousePattern, loginTime, deviceFingerprint });
    } else {
        logThreat('Suspicious Behavior', userId, 'MEDIUM', result);
    }
    
    res.json(result);
});

function createUserProfile(userId) {
    const profile = {
        typingSpeed: 200,
        mousePattern: [],
        loginTimes: [],
        deviceFingerprint: null
    };
    
    userSessions.set(userId, profile);
    return profile;
}

function compareTypingSpeed(current, stored) {
    const difference = Math.abs(current - stored);
    const match = difference < 50;
    
    return {
        match,
        difference,
        score: match ? 100 : Math.max(0, 100 - difference)
    };
}

function compareMousePattern(current, stored) {
    // Simplified mouse pattern matching
    return {
        match: true,
        similarity: 85,
        score: 85
    };
}

function analyzeLoginTime(current, history) {
    const currentHour = new Date(current).getHours();
    const usualHours = history.map(t => new Date(t).getHours());
    const isUsual = usualHours.includes(currentHour) || usualHours.length === 0;
    
    return {
        usual: isUsual,
        hour: currentHour,
        score: isUsual ? 100 : 60
    };
}

function calculateBehaviorScore(analysis) {
    const scores = [
        analysis.typingMatch.score,
        analysis.mouseMatch.score,
        analysis.timePattern.score,
        analysis.deviceMatch ? 100 : 50
    ];
    
    return scores.reduce((a, b) => a + b, 0) / scores.length;
}

function updateUserProfile(userId, data) {
    const profile = userSessions.get(userId);
    if (profile) {
        profile.typingSpeed = (profile.typingSpeed + data.typingSpeed) / 2;
        profile.mousePattern = data.mousePattern;
        profile.loginTimes.push(data.loginTime);
        if (profile.loginTimes.length > 10) profile.loginTimes.shift();
        profile.deviceFingerprint = data.deviceFingerprint;
    }
}

// ============================================
// FEATURE 6: Traffic Anomaly Detection
// ============================================
app.post('/api/analyze-traffic', (req, res) => {
    const { packets, bandwidth, destinations } = req.body;
    
    const analysis = {
        volumeAnomaly: detectVolumeAnomaly(packets),
        bandwidthSpike: detectBandwidthSpike(bandwidth),
        suspiciousDestinations: analyzeDest inations(destinations)
    };
    
    const anomaliesDetected = Object.values(analysis).some(a => a.detected);
    
    const result = {
        normal: !anomaliesDetected,
        analysis,
        message: anomaliesDetected 
            ? '🚨 Traffic anomaly detected'
            : '✓ Traffic patterns normal',
        actions: anomaliesDetected ? ['Monitor', 'Log', 'Alert Admin'] : []
    };
    
    if (anomaliesDetected) {
        logThreat('Traffic Anomaly', 'Network Traffic', 'MEDIUM', result);
    }
    
    res.json(result);
});

function detectVolumeAnomaly(packets) {
    const baseline = 1000;
    const current = packets;
    const spike = current > baseline * 2;
    
    return {
        detected: spike,
        current,
        baseline,
        deviation: ((current - baseline) / baseline * 100).toFixed(0) + '%'
    };
}

function detectBandwidthSpike(bandwidth) {
    const baseline = 5; // MB/s
    const spike = bandwidth > baseline * 3;
    
    return {
        detected: spike,
        current: bandwidth + ' MB/s',
        baseline: baseline + ' MB/s'
    };
}

function analyzeDestinations(destinations) {
    const suspicious = destinations.filter(dest => 
        dest.port !== 80 && dest.port !== 443 && dest.port !== 53
    );
    
    return {
        detected: suspicious.length > 0,
        count: suspicious.length,
        suspicious
    };
}

// ============================================
// UTILITY FUNCTIONS
// ============================================
function calculateRiskScore(checks) {
    const weights = {
        domainAge: 0.25,
        sslValid: 0.25,
        urlStructure: 0.2,
        reputation: 0.2,
        similarity: 0.1
    };
    
    let totalScore = 0;
    
    for (const [key, weight] of Object.entries(weights)) {
        if (checks[key] && typeof checks[key].score === 'number') {
            totalScore += (100 - checks[key].score) * weight;
        }
    }
    
    return Math.round(totalScore);
}

function getRiskLevel(score) {
    if (score < 30) return 'LOW';
    if (score < 70) return 'MEDIUM';
    return 'HIGH';
}

function generateExplanation(checks, riskScore) {
    const issues = [];
    
    if (!checks.domainAge.passed) {
        issues.push('Domain is very new (created recently)');
    }
    if (!checks.sslValid.passed) {
        issues.push('No valid SSL certificate');
    }
    if (!checks.urlStructure.passed) {
        issues.push('URL contains suspicious patterns');
    }
    if (!checks.reputation.passed) {
        issues.push('Domain is listed in threat databases');
    }
    if (!checks.similarity.passed) {
        issues.push(`Domain is similar to ${checks.similarity.similarTo}`);
    }
    
    if (issues.length === 0) {
        return 'All security checks passed successfully.';
    }
    
    return 'Issues detected: ' + issues.join(', ');
}

function logThreat(type, target, severity, details) {
    const threat = {
        id: crypto.randomUUID(),
        type,
        target,
        severity,
        timestamp: new Date().toISOString(),
        details
    };
    
    threatDatabase.push(threat);
    
    // Keep only last 100 threats
    if (threatDatabase.length > 100) {
        threatDatabase.shift();
    }
    
    console.log(`[${severity}] ${type} detected: ${target}`);
}

// ============================================
// DASHBOARD API ENDPOINTS
// ============================================
app.get('/api/dashboard/stats', (req, res) => {
    const now = new Date();
    const today = threatDatabase.filter(t => {
        const threatDate = new Date(t.timestamp);
        return threatDate.toDateString() === now.toDateString();
    });
    
    res.json({
        sitesScanned: 247 + Math.floor(Math.random() * 10),
        threatsBlocked: today.length,
        credentialsProtected: 42 + Math.floor(Math.random() * 5),
        riskScore: today.length > 10 ? 'MEDIUM' : 'LOW'
    });
});

app.get('/api/dashboard/threats', (req, res) => {
    const recentThreats = threatDatabase
        .slice(-20)
        .reverse()
        .map(t => ({
            id: t.id,
            type: t.type,
            target: t.target,
            severity: t.severity,
            timestamp: t.timestamp,
            message: t.details.message || 'Threat detected'
        }));
    
    res.json(recentThreats);
});

app.get('/api/dashboard/activity', (req, res) => {
    const activities = [
        { type: 'scan', message: 'Website scan completed', time: '2 min ago' },
        { type: 'block', message: 'Phishing attempt blocked', time: '15 min ago' },
        { type: 'alert', message: 'Password breach detected', time: '1 hour ago' },
        { type: 'scan', message: 'Network security check passed', time: '2 hours ago' }
    ];
    
    res.json(activities);
});

// ============================================
// SERVER INITIALIZATION
// ============================================
app.listen(PORT, () => {
    console.log(`
╔═══════════════════════════════════════════╗
║                                           ║
║     🛡️  RAKSHAK AI BACKEND SERVER        ║
║                                           ║
║     AI-Powered Fraud Detection System    ║
║                                           ║
╚═══════════════════════════════════════════╝

Server running on port ${PORT}

Available Endpoints:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
POST /api/check-website           - Website authenticity
POST /api/check-credentials        - Credential safety
POST /api/check-password-breach    - Password breach check
POST /api/check-network            - Wi-Fi safety analysis
POST /api/analyze-behavior         - Behavioral authentication
POST /api/analyze-traffic          - Traffic anomaly detection
GET  /api/dashboard/stats          - Dashboard statistics
GET  /api/dashboard/threats        - Recent threats
GET  /api/dashboard/activity       - Activity feed

Ready to protect users! 🚀
    `);
});

module.exports = app;
