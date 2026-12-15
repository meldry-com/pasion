# Admin API

Pasion provides a REST-like API for administrators to manage the service.
This API is intended to build tools on top of Pasion, and is only available to administrators.

## Live registration policy

Apply the Pasion database migrations and upgrade all replicas before using **Users → Sign-in accounts → Registration** in Padmin. **Server default** keeps the original server configuration, including legacy per-method flags. A saved override takes precedence over that configuration across restarts and redeployments. It does not edit the configuration file or the Paloud workspace settings.

With admin authorization, read `GET /api/admin/v1/registration-policy`. The response includes the effective `registration_mode` (possibly null for legacy settings), nullable `override_mode`, and `revision`. Send `PATCH` to the same URL with the revision you read, for example `{"registration_mode":"closed","revision":0}`. On HTTP 409, reload and review the new policy before retrying.

- `open` allows public signup, including password registration when password login is enabled.
- `invite_only` requires password login and a valid registration token. Existing valid tokens remain usable.
- `closed` blocks self-registration. Existing users can sign in and administrators can provision members.
- `inherit` removes the override and restores the loaded server configuration.

Changes apply to subsequent requests on all instances sharing the Pasion database without restarting the workspace. This policy controls Pasion signup only. Check any separate Palpo registration endpoint independently.

## Private community accounts

Keep public registration disabled. For new members, use **Users → Sign-in accounts → Create account** in Padmin. Pasion provisions the Matrix user on Palpo.

For an existing Matrix user, verify the member’s identity and server first. Choose **Link existing Matrix user**, enter only the local username (for example, `louise`), and confirm. Set a password on the resulting account page if the member uses password sign-in. Linking does not copy a Palpo password or change the Matrix profile.

The equivalent admin request is `POST /api/admin/v1/users/link-existing` with JSON body `{"username":"louise"}`. A successful request returns the new Pasion account (201). A missing Matrix user returns 404. An existing Pasion account or an ineligible target returns 409. Only active, unlocked, non-admin local members outside guest and application service accounts are eligible. Upgrade Palpo before Pasion and Padmin. Older Palpo versions cannot confirm eligibility.

## Enabling the API

The API isn't exposed by default, and must be added to either a public or a private HTTP listener.
It is considered safe to expose the API to the public, as access to it is gated by the `urn:pasion:admin` scope (the legacy `urn:mas:admin` scope is also accepted for backward compatibility).

To enable the API, tweak the [`http.listeners`](../reference/configuration.md#httplisteners) configuration section to add the `adminapi` resource:

```yaml
http:
  listeners:
    - name: web
      resources:
        # Other public resources
        - name: discovery
        # …
        - name: adminapi
      binds:
        - address: "[::]:8080"
    # or to a separate, internal listener:
    - name: internal
      resources:
        # Other internal resources
        - name: health
        - name: prometheus
        # …
        - name: adminapi
      binds:
        - host: localhost
          port: 8081
```

## Reference documentation

The API is documented using the [OpenAPI specification](https://spec.openapis.org/oas/v3.1.0).
The API schema is available [here](../api/spec.json).
This schema can be viewed in tools like Swagger UI, available [here](../api/).

If admin API is enabled, Pasion serves the specification at
`/api-doc/admin/openapi.json` and Swagger UI at `/admin-swagger-ui` (under the
configured HTTP mount prefix, if any).

## Authentication

All requests to the admin API are gated either using access tokens obtained using OAuth 2.0 grants,
or using personal access tokens (which must currently be issued through the Admin API).

They must have the [`urn:pasion:admin`](../reference/scopes.md#urnpasionadmin) scope (or the legacy [`urn:mas:admin`](../reference/scopes.md#urnmasadmin) scope).

### User-interactive tools

If the intent is to build admin tools where the administrator logs in themselves, interactive grants like the [authorization code] grant or the [device authorization] grant should be used.

In this case, whether the user can request admin access or not is defined by the `can_request_admin` attribute of the user.

To try it out in Swagger UI, a client can be defined statically in the configuration file like this:

```yaml
clients:
  - client_id: 01J44Q10GR4AMTFZEEF936DTCM
    # For the authorization_code grant, Swagger UI uses the client_secret_post authentication method
    client_auth_method: client_secret_post
    client_secret: wie9oh2EekeeDeithei9Eipaeh2sohte
    redirect_uris:
      # The Swagger UI callback in the hosted documentation
      - https://palpo-im.github.io/pasion/api/oauth2-redirect.html
      # The Swagger UI callback hosted by the service
      - https://auth.example.com/api/doc/oauth2-callback
```

Then, in Swagger UI, click on the "Authorize" button.
In the modal, enter the client ID and client secret **in the `authorizationCode` section**, select the `urn:pasion:admin` scope and click on the "Authorize" button.

### Automated tools

Administrative scopes are only ever granted to administrator users, so the client credentials grant (which has no user) cannot be used to access the Admin API.

Tools that are not meant to be used by humans should instead use a personal access token acting as an administrator user.
Such a token can be created by an existing administrator with `POST /api/admin/v1/personal-sessions`:

```json
{
  "actor_user_id": "01J2KDPHTZYW3TAT1SKVAD63SQ",
  "human_name": "Provisioning bot",
  "scope": "urn:pasion:admin",
  "expires_in": 31536000
}
```

The token stops working as soon as the actor user loses its `admin` flag, is locked or is deactivated.
It is good practice to create a dedicated administrator user for each tool.

The create request above is a bare JSON object, not a `data.attributes`
envelope. `actor_user_id` is the Pasion user's ULID. It is distinct from the
owner, which the server derives from the authenticated caller. The response
is a resource envelope, with `human_name`, `actor_user_id`, `owner_user_id` /
`owner_client_id` and `access_token` under `data.attributes`. The secret is
returned only when creating or regenerating a token, never by list/get.

`expires_in` is the new token's lifetime **in seconds**. Omission or `null`
creates a non-expiring token; it does not preserve a previous token's expiry.
Regeneration accepts an optional bare JSON body with this same field, and
still requires the authenticated caller to own the personal session.
An invalid JSON body or invalid lifetime is rejected before rotating anything.
The response's `expires_at` is an absolute timestamp, not a lifetime.

## Published notification templates

`GET /api/admin/v1/notification-templates` returns supported keys and their
`channels`: `verification` supports `email` and `sms`; `recovery` supports
`email`. Unsupported key/channel pairs are rejected rather than published
without a delivery consumer. Publish with a bare JSON request:

```json
{
  "template_key": "verification",
  "channel": "email",
  "locale": "zh-CN",
  "subject_template": "Verify your address",
  "body_template": "Your code is {{ authentication_code.code }}"
}
```

Versions are immutable and numbered per key/channel, including concurrent
publications. Locale tags are normalized and returned accurately. At each
delivery attempt, the worker selects the latest published version for the
key/channel and exact requested locale, then parent tags (for example,
`zh-Hans-CN`, `zh-Hans`, `zh`), then `en`. If none exists, it uses the
configured templates/provider defaults. Existing built-in verification email
fallbacks retain their English policy; published overrides can use the
requested locale. The selection is made before releasing the database
transaction and calling the provider. Retries can select a newer publication.

Email overrides send a plain-text body, with no stale built-in HTML alternative.
An omitted subject uses the configured subject. Available context includes
`lang` and `authentication_code.code` for verification, or `lang`,
`user.username`, and `recovery_link` for recovery. SMS context includes `lang`
and `code`; omit `subject_template`. SMS bodies are free-form text for
text transports. Aliyun and Tencent Cloud require their configured provider
template's parameter JSON instead (for example `{"code":"{{ code }}"}` for
Aliyun, `["{{ code }}"]` for Tencent); publishing does not change the provider's
approved template ID or bypass its content rules.

Invalid template syntax is rejected at publication. Missing variables and
other render errors fail delivery without sending a fallback message;
repository errors are retried without sending. No verification code or rendered
notification body is printed by the delivery code.


## General API shape

The API takes inspiration from the [JSON API](https://jsonapi.org/) specification for its request and response shapes.

### Single resource

When querying a single resource, the response is generally shaped like this:

```json
{
  "data": {
    "type": "type-of-the-resource",
    "id": "unique-id-for-the-resource",
    "attributes": {
      "some-attribute": "some-value"
    },
    "links": {
      "self": "/api/admin/v1/type-of-the-resource/unique-id-for-the-resource"
    }
  },
  "links": {
    "self": "/api/admin/v1/type-of-the-resource/unique-id-for-the-resource"
  }
}
```

### List of resources

When querying a list of resources, the response is generally shaped like this:

```json
{
  "meta": {
    "count": 42
  },
  "data": [
    {
      "type": "type-of-the-resource",
      "id": "unique-id-for-the-resource",
      "attributes": {
        "some-attribute": "some-value"
      },
      "links": {
        "self": "/api/admin/v1/type-of-the-resource/unique-id-for-the-resource"
      }
    },
    { "...": "..." },
    { "...": "..." }
  ],
  "links": {
    "self": "/api/admin/v1/type-of-the-resource?page[first]=10&page[after]=some-id",
    "first": "/api/admin/v1/type-of-the-resource?page[first]=10",
    "last": "/api/admin/v1/type-of-the-resource?page[last]=10",
    "next": "/api/admin/v1/type-of-the-resource?page[first]=10&page[after]=some-id",
    "prev": "/api/admin/v1/type-of-the-resource?page[last]=10&page[before]=some-id"
  }
}
```

The `meta` will have the total number of items in it, and the `links` object contains the links to the next and previous pages, if any.

Pagination is cursor-based, where the ID of items is used as the cursor.
Resources can be paginated forwards using the `page[after]` and `page[first]` parameters, and backwards using the `page[before]` and `page[last]` parameters.

### Error responses

Error responses will use a 4xx or 5xx status code, with the following shape:

```json
{
  "errors": [
    {
      "title": "Error title"
    }
  ]
}
```

Well-known error codes are not yet specified.

## Example

Assuming `ACCESS_TOKEN` holds a personal access token of an administrator user with the `urn:pasion:admin` scope (see [automated tools](#automated-tools)):

`curl` example to list the users that are not locked and have the `can_request_admin` flag set to `true`:

```bash
# List users (The -g flag prevents curl from interpreting the brackets in the URL)
curl \
  -g \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  'https://auth.example.com/api/admin/v1/users?filter[can_request_admin]=true&filter[status]=active&page[first]=100' \
  | jq
```

<details>
<summary>
Sample output
</summary>

```json
{
  "meta": {
    "count": 2
  },
  "data": [
    {
      "type": "user",
      "id": "01J2KDPHTZYW3TAT1SKVAD63SQ",
      "attributes": {
        "username": "kilgore-trout",
        "created_at": "2024-07-12T12:11:46.911578Z",
        "locked_at": null,
        "can_request_admin": true
      },
      "links": {
        "self": "/api/admin/v1/users/01J2KDPHTZYW3TAT1SKVAD63SQ"
      }
    },
    {
      "type": "user",
      "id": "01J3G5W8MRMBJ93ZYEGX2BN6NK",
      "attributes": {
        "username": "quentin",
        "created_at": "2024-07-23T16:13:04.024378Z",
        "locked_at": null,
        "can_request_admin": true
      },
      "links": {
        "self": "/api/admin/v1/users/01J3G5W8MRMBJ93ZYEGX2BN6NK"
      }
    }
  ],
  "links": {
    "self": "/api/admin/v1/users?filter[can_request_admin]=true&filter[status]=active&page[first]=100",
    "first": "/api/admin/v1/users?filter[can_request_admin]=true&filter[status]=active&page[first]=100",
    "last": "/api/admin/v1/users?filter[can_request_admin]=true&filter[status]=active&page[last]=100"
  }
}
```

</details>

[authorization code]: ../topics/authorization.md#authorization-code-grant
[device authorization]: ../topics/authorization.md#device-authorization-grant
