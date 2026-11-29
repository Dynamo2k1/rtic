# Third-party fixtures: OpenAPI Initiative examples

These files are unmodified copies of example OpenAPI documents published by the OpenAPI Initiative
in <https://github.com/OAI/learn.openapis.org> (directory `examples/`, commit
`43d21428f2724a80116bfb7f12c9bd10a6e8de75`, retrieved 2026-11-29). That repository is licensed under
the Creative Commons Attribution 4.0 International license (CC BY 4.0,
<https://creativecommons.org/licenses/by/4.0/>). Copyright the OpenAPI Initiative and contributors.
Only the file names were changed:

| File here | Upstream path | SHA-256 |
|---|---|---|
| petstore-3.0.yaml | examples/v3.0/petstore.yaml | cefaafa05eee75b1888762dea08a295f245e9f3e4bdb8777f4bdfed09e335339 |
| petstore-expanded-3.0.yaml | examples/v3.0/petstore-expanded.yaml | abc68d08c674c8f0415aaeeb87c4203d5dd7257cdb79ac7ccb0446d1c5b9a7c2 |
| api-with-examples-3.0.json | examples/v3.0/api-with-examples.json | 875dbb3fbc5ae9d512965fe9fdc6a0da3c47314061b8f9bbf082b1c94188234f |
| petstore-with-external-docs-2.0.json | examples/v2.0/json/petstore-with-external-docs.json | 5b34c38cd1052a8614ea73740fd1e2d52f9ffbe111041348bdeec938a186061c |
| webhook-example-3.1.yaml | examples/v3.1/webhook-example.yaml | 1bf9c928e1d42d5ffd3d793dbc6b569bd47a97a4679ee5c85cd78091136ab2a4 |

They are used only as parser input in tests. The hosts they name (for example
`petstore.swagger.io`) are never contacted: RTIC has no network code, and the tests do not put
those hosts in scope.
