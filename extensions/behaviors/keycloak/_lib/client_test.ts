import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { withMockedFetch } from "@swamp-club/swamp-testing";
import { createdId, decodeJwtPayload, KeycloakApiError, KeycloakClient, serverRoot } from "./client.ts";
import { name1, seg } from "./common.ts";
import { fakeJwt } from "./fake_server_test_util.ts";

const opts = {
  baseUrl: "https://sso.example.com/",
  realm: "demo",
  authRealm: "master",
  clientId: "swamp",
  clientSecret: "s3cret-value",
  maxRetries: 2,
  sleep: () => Promise.resolve(),
};

const token = () => Response.json({ access_token: fakeJwt({ sub: "me" }), expires_in: 300 });

Deno.test("needs a secret or a username and password", () => {
  let e = (() => {
    try {
      new KeycloakClient({ ...opts, clientSecret: undefined });
    } catch (err) {
      return err as Error;
    }
  })();
  assertStringIncludes(e!.message, "credentials are missing");
  e = (() => {
    try {
      new KeycloakClient({ ...opts, username: "admin" });
    } catch (err) {
      return err as Error;
    }
  })();
  assertStringIncludes(e!.message, "go together");
});

Deno.test("uses client credentials, or the password grant when a username is set", async () => {
  const forms: string[] = [];
  const handler = async (req: Request) => {
    if (req.url.includes("/token")) {
      forms.push(await req.text());
      return token();
    }
    return Response.json({ realm: "demo" });
  };
  await withMockedFetch(handler, () => new KeycloakClient(opts).get(""));
  await withMockedFetch(
    handler,
    () =>
      new KeycloakClient({
        ...opts,
        clientId: "admin-cli",
        clientSecret: undefined,
        username: "admin",
        password: "pw-123456",
      })
        .get(""),
  );
  assertStringIncludes(forms[0], "grant_type=client_credentials");
  assertStringIncludes(forms[0], "client_secret=s3cret-value");
  assertStringIncludes(forms[1], "grant_type=password");
  assertStringIncludes(forms[1], "username=admin");
});

Deno.test("reuses the token until it nears expiry", async () => {
  let tokens = 0;
  const client = new KeycloakClient(opts);
  await withMockedFetch((req) => {
    if (req.url.includes("/token")) {
      tokens++;
      return token();
    }
    return Response.json([]);
  }, async () => {
    await client.get("/users");
    await client.get("/groups");
  });
  assertEquals(tokens, 1);
});

Deno.test("turns Keycloak error bodies into readable errors without leaking secrets", async () => {
  const client = new KeycloakClient(opts);
  const e = await assertRejects(
    () =>
      withMockedFetch((req) => {
        if (req.url.includes("/token")) return token();
        return Response.json(
          { field: "email", errorMessage: "error-invalid-email", params: ["email", "s3cret-value"] },
          {
            status: 400,
          },
        );
      }, () => client.post("/users", {})),
    KeycloakApiError,
  );
  assertEquals(e.status, 400);
  assertEquals(e.field, "email");
  assertStringIncludes(e.message, "error-invalid-email");
  assert(!e.message.includes("s3cret-value"));
});

Deno.test("explains a rejected token request", async () => {
  const client = new KeycloakClient(opts);
  const e = await assertRejects(
    () =>
      withMockedFetch(
        () =>
          Response.json({ error: "unauthorized_client", error_description: "Invalid client credentials" }, {
            status: 401,
          }),
        () => client.get(""),
      ),
    KeycloakApiError,
  );
  assertStringIncludes(e.message, "Invalid client credentials");
  assertStringIncludes(e.message, "service accounts enabled");
});

Deno.test("retries gateway errors on reads but not on writes", async () => {
  let gets = 0;
  let posts = 0;
  const client = new KeycloakClient(opts);
  const handler = (req: Request) => {
    if (req.url.includes("/token")) return token();
    if (req.method === "GET") gets++;
    else posts++;
    return new Response("bad gateway", { status: 502 });
  };
  await assertRejects(() => withMockedFetch(handler, () => client.get("/users")), KeycloakApiError);
  await assertRejects(() => withMockedFetch(handler, () => client.post("/users", {})), KeycloakApiError);
  assertEquals(gets, 3);
  assertEquals(posts, 1);
});

Deno.test("paginates with first/max and reports truncation", async () => {
  const all = Array.from({ length: 250 }, (_, i) => ({ id: i }));
  const handler = (req: Request) => {
    if (req.url.includes("/token")) return token();
    const u = new URL(req.url);
    const first = Number(u.searchParams.get("first"));
    const max = Number(u.searchParams.get("max"));
    return Response.json(all.slice(first, first + max));
  };
  const client = new KeycloakClient(opts);
  const full = await withMockedFetch(handler, () => client.paginate("/users", {}, 1000));
  assertEquals(full.result.items.length, 250);
  assertEquals(full.result.truncated, false);
  const cut = await withMockedFetch(handler, () => client.paginate("/users", {}, 200));
  assertEquals(cut.result.items.length, 200);
  assertEquals(cut.result.truncated, true);
  const exact = await withMockedFetch(handler, () => client.paginate("/users", {}, 250));
  assertEquals(exact.result.truncated, false);
});

Deno.test("small helpers", () => {
  assertEquals(serverRoot("https://sso.example.com/auth/"), "https://sso.example.com/auth");
  assertEquals(createdId(new Headers({ Location: "https://x/admin/realms/demo/users/abc-123" })), "abc-123");
  assertEquals(decodeJwtPayload(fakeJwt({ sub: "u1" })).sub, "u1");
  assertEquals(decodeJwtPayload("garbage"), {});
  // Record names stay unique: separators inside a part are escaped.
  assert(seg("a.b") !== seg("a") + "." + seg("b"));
  assertEquals(seg("app-admin"), "app%2Dadmin");
  assertEquals(name1("john.doe@example.com"), "john.doe@example.com");
  assertEquals(name1("trailing."), "trailing%2E");
  assertEquals(name1("a/b"), "a%2Fb");
  // Upper case is escaped, so names differing only in case stay apart on case-insensitive file systems.
  assert(seg("Admin") !== seg("admin"));
  assert(name1("Acme") !== name1("acme"));
});
