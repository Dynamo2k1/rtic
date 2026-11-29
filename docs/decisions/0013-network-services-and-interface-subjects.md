# ADR-0013: Network services as interfaces; obligations on interfaces

- Status: accepted
- Date: 2026-11-29

## Context
Domain expansion (spec §14 Phase 8) starts with network services. A scanner reports host:port services
with a product and version. Assessment objectives such as TLS configuration or default credentials apply to
those services, and TLS also applies to the HTTPS origins RTIC already knows from web imports.

## Decision
1. A network service is an `interface` of kind `network_service`, next to `web_origin`. It has an identity
   key `tcp://host:port` and stores transport, service name, product, version, TLS and an observation count.
   No new subject table.
2. Obligations can target `operation` or `interface` (`subject_type`). A composite foreign key cannot point
   at two tables, so triggers enforce that the subject exists in the same engagement, and that subjects are
   immutable once set. A CHECK ties the ID prefix to the subject type.
3. Pack predicates are typed per subject (`interface_kind`, `service_in`, `port_in`, `transport`, `tls`,
   `service_identified`, `version_known`), and a pack is rejected if a control uses predicates of the other
   subject type. An unidentified service yields *unknown*, never a guess from the port.
4. Services are versioned in `subject_version`. A change of name, product, version or TLS is material.
5. Migration 0007 rebuilds `interface`, `control_template`, `assessment_obligation`, `subject_version` and
   `evidence_artifact` (new kind `service_scan`) with the checked 12-step procedure (ADR-0011).
6. Upgrade tests run against a frozen workspace written by rtic at schema 5 (`tests/fixtures/
   workspace-schema5.sql`, generated from commit 4076acc), not against today's code on an old schema.

## Consequences
- Reports and the matrix show interface subjects by identity key and service; the report SQL now
  left-joins subjects, so no obligation can silently drop out of an export (a bug the change exposed).
- Directory and cloud objects will need their own subject type; interfaces only fit network-reachable
  services.
