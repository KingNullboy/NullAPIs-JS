const dns = require('dns');
const ipaddr = require('ipaddr.js');
const { logger } = require('../logger');

const isForbiddenIP = (ip) => {
    if (!ip || typeof ip !== 'string') return true;
    try {
        const addr = ipaddr.parse(ip);
        const range = addr.range();
        const forbidden = ['loopback', 'linkLocal', 'private', 'uniqueLocal', 'unspecified', 'multicast', 'reserved'];
        
        if (forbidden.includes(range)) return true;
        
        if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress()) {
            return isForbiddenIP(addr.toIPv4Address().toString());
        }
        
        return false;
    } catch (e) { 
        return true; 
    }
};

const ssrfSafeLookup = (hostname, options, callback) => {
    // We ignore the 'options' passed by Axios to force a consistent callback format
    dns.lookup(hostname, { all: false }, (err, address, family) => {
        if (err) return callback(err);

        // If for some reason address is still an object or array, extract it
        let ip = address;
        if (Array.isArray(address)) ip = address[0]?.address || address[0];
        if (typeof address === 'object' && address !== null) ip = address.address;

        if (isForbiddenIP(ip)) {
            logger.warn(`SSRF attempt blocked for hostname: ${hostname} (IP: ${ip})`);
            return callback(new Error("SSRF Access Denied"));
        }

        callback(null, ip, family || 4);
    });
};

module.exports = { ssrfSafeLookup };
