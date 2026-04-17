const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');
const { logger } = require('../logger');

const isForbiddenIP = (ip) => {
    try {
        const addr = ipaddr.parse(ip);
        const forbidden = ['loopback', 'linkLocal', 'private', 'uniqueLocal', 'unspecified', 'multicast', 'reserved'];
        if (forbidden.includes(addr.range())) return true;
        if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress()) return isForbiddenIP(addr.toIPv4Address().toString());
        return false;
    } catch (e) { return true; }
};

const ssrfSafeLookup = async (hostname, options, callback) => {
    try {
        const addr = await dns.lookup(hostname, { all: false });
        if (isForbiddenIP(addr.address)) {
            logger.warn(`SSRF attempt blocked for hostname: ${hostname} (IP: ${addr.address})`);
            return callback(new Error("SSRF Access Denied"));
        }
        callback(null, addr.address, addr.family);
    } catch (err) { callback(err); }
};

module.exports = { ssrfSafeLookup };
