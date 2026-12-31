-- Findings carry a CVSS vector and one weakness ID. The score is always computed from the vector
-- (rtic.domain.cvss), so a stored or restored score can never disagree with it.
ALTER TABLE finding ADD COLUMN cvss_vector TEXT
    CHECK (cvss_vector IS NULL OR cvss_vector GLOB 'CVSS:[34].[01]/*');
ALTER TABLE finding ADD COLUMN cwe_id TEXT
    CHECK (cwe_id IS NULL OR (cwe_id GLOB 'CWE-[1-9]*' AND substr(cwe_id, 5) NOT GLOB '*[^0-9]*'));
