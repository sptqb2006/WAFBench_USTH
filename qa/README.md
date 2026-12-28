# Offline QA data

The small session in `fixtures/session.json` is hand-written test input.
Its deterministic UUIDs, response codes, times and labels are synthetic.
It contains no request data and measures no live system. The second row
records the threshold at collection time. The third has no audit score.
The last row is a server error with a valid client duration.

Keep measured session exports under the ignored `runner/results/` path.
Archive originals, checksums and runtime metadata separately with restricted
permissions outside the checkout. Keep demo data separate from both sources.
Do not import these fixtures as application events, benchmark results or
evidence of protection.
