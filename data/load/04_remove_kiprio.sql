DELETE FROM api_sources WHERE api_id IN (SELECT id FROM apis WHERE host='kiprio.com');
DELETE FROM apis WHERE host='kiprio.com';
