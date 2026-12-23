package main

import rego.v1

# 1. Block potential secrets hardcoded in ENV instructions
secrets_env := ["passwd", "password", "secret", "key", "token", "apikey"]

deny contains msg if {
  some i
  input[i].Cmd == "env"
  val := lower(concat(" ", input[i].Value))
  some s in secrets_env
  contains(val, s)
  msg := sprintf("Line %d: Potential secret detected in ENV: %s", [i, val])
}

# 2. Disallow unversioned or ':latest' base image tags
deny contains msg if {
  some i
  input[i].Cmd == "from"
  parts := split(input[i].Value[0], ":")
  count(parts) == 1
  msg := sprintf("Line %d: Pin an explicit version tag instead of unversioned base image", [i])
}

deny contains msg if {
  some i
  input[i].Cmd == "from"
  parts := split(input[i].Value[0], ":")
  count(parts) > 1
  contains(lower(parts[1]), "latest")
  msg := sprintf("Line %d: Do not use ':latest' tag for base images", [i])
}

# 3. Prefer COPY over ADD
deny contains msg if {
  some i
  input[i].Cmd == "add"
  msg := sprintf("Line %d: Use COPY instead of ADD", [i])
}

# 4. Require switching to a non-root USER
any_user if {
  some i
  input[i].Cmd == "user"
}

deny contains msg if {
  not any_user
  msg := "Dockerfile must specify a non-root USER instruction"
}
