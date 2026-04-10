const express = require('express');
const dns = require('dns');
const validator = require('validator');

const app = express();
app.use(express.json());
const cors = require('cors');
app.use(cors());

// API key auth middleware
app.use((req, res, next) => {
  if (req.path === '/health') return next();
  const key = req.headers['x-api-key'];
  if (process.env.API_KEY && (!key || key !== process.env.API_KEY)) {
    return res.status(401).json({ success: false, error: 'Invalid or missing API key' });
  }
  next();
});

// DNS health check endpoint
app.post('/dns-health', async (req, res) => {
  try {
    const { domain } = req.body;
    if (!domain || !validator.isFQDN(domain)) {
      return res.status(400).json({ success: false, error: 'Invalid domain name' });
    }

    const results = await dnsHealthCheck(domain);
    res.json({ success: true, data: results });
  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, error: 'Internal Server Error' });
  }
});

// DNS health check function
async function dnsHealthCheck(domain) {
  const results = {};

  // Check if domain resolves
  try {
    await new Promise((resolve, reject) => {
      dns.resolve(domain, 'A', (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
    results.resolves = true;
  } catch (error) {
    results.resolves = false;
  }

  // MX records
  try {
    const mxRecords = await new Promise((resolve, reject) => {
      dns.resolve(domain, 'MX', (err, records) => {
        if (err) reject(err);
        else resolve(records);
      });
    });
    results.mx = { exists: true, records: mxRecords };
  } catch (error) {
    results.mx = { exists: false };
  }

  // SPF records
  try {
    const spfRecords = await new Promise((resolve, reject) => {
      dns.resolveTxt(`${domain}.`, (err, records) => {
        if (err) reject(err);
        else {
          const spfRecords = records.find((record) => record.some((txt) => txt.startsWith('v=spf1')));
          resolve(spfRecords);
        }
      });
    });
    results.spf = { exists: !!spfRecords, records: spfRecords };
  } catch (error) {
    results.spf = { exists: false };
  }

  // DKIM records
  try {
    const dkimRecords = await new Promise((resolve, reject) => {
      dns.resolveTxt(`${domain}.`, (err, records) => {
        if (err) reject(err);
        else {
          const dkimRecords = records.find((record) => record.some((txt) => txt.startsWith('default._domainkey')));
          resolve(dkimRecords);
        }
      });
    });
    results.dkim = { exists: !!dkimRecords, records: dkimRecords };
  } catch (error) {
    results.dkim = { exists: false };
  }

  return results;
}

// 404 handler
app.use((req, res) => {
  res.status(404).json({ success: false, error: 'Not Found' });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ success: false, error: 'Internal Server Error' });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});