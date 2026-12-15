---
"permdock": minor
---

`permdock cedar schema` writes the permission catalog as a Cedar schema, and `permdock cedar check --cedar policies.json` fails when a Cedar policy permits a role what the PermDock policy denies it. A permit to everyone is also compared with a principal without a role. Neither translates a policy, and neither needs a Cedar package.
