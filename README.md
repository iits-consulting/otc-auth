# OTC-Auth

Open Source CLI for the Authorization with the Open Telekom Cloud.

[![License: GPLv3](https://img.shields.io/badge/GitHub-GPL--3.0-informational)](https://github.com/iits-consulting/otc-auth/blob/main/LICENSE)
![Build](https://github.com/iits-consulting/otc-auth/workflows/Build/badge.svg)
[![Go Report Card](https://goreportcard.com/badge/github.com/iits-consulting/otc-auth)](https://goreportcard.com/report/github.com/iits-consulting/otc-auth)
![CodeQL](https://github.com/iits-consulting/otc-auth/workflows/CodeQL/badge.svg)
![ViewCount](https://views.whatilearened.today/views/github/iits-consulting/otc-auth.svg)

With this CLI you can log in to the OTC through its Identity Access Manager (IAM) or through an external Identity
Provider (IdP) in order to get an unscoped token. The allowed protocols for IdP login are SAML and OIDC. When logging in
directly with Telekom's IAM it is also possible to use Multi-Factor Authentication (MFA) in the process.

After you have retrieved an unscoped token, you can use it to get a list of the clusters in a project from the Cloud
Container Engine (CCE) and also get the remote kube config file and merge with your local file.

This tool can also be used to manage (create) a pair of Access Key/ Secret Key in order to make requests more secure.

## Table of contents

* [Demo](#demo)
* [Install](#install)
    * [Linux/BSD/Unix](#linuxbsdunix)
    * [Mac](#macos)
    * [Windows/Other](#windowsother)
* Usage
    * [Login](#login)
        * [Service Provider Login (IAM)](#service-provider-login-iam)
        * [Identity Provider Login (IdP)](#identity-provider-login-idp)
            * [External IdP and SAML](#external-idp-and-saml)
            * [External IdP and OIDC](#external-idp-and-oidc)
            * [Service Account via external IdP and OIDC](#service-account-via-external-idp-and-oidc)
        * [OIDC Scopes](#oidc-scopes)
        * [Remove Login](#remove-login)
    * [List Projects](#list-projects)
    * [Cloud Container Engine](#cloud-container-engine)
    * [Manage Access Key and Secret Key Pair](#manage-access-key-and-secret-key-pair)
    * [Openstack Integration](#openstack-integration)
    * [Environment Variables](#environment-variables)
    * [Auto-Completions](#auto-completions)
    * [Debugging](#debugging)

## Demo

https://user-images.githubusercontent.com/19291722/208880256-b0da924e-254e-4bc4-b9ee-396c43234a5b.mp4

## Install

### Linux/BSD/Unix

We have repos set up
for [Arch](https://aur.archlinux.org/packages/otc-auth), [Debian](https://github.com/iits-consulting/ppa), [Fedora](https://github.com/iits-consulting/rpm-repo)
and [Alpine](https://github.com/iits-consulting/apk-repo).

Alternatively, you can download and use the binaries from our [releases page](https://github.com/iits-consulting/otc-auth/releases). Remember to add it to your PATH! Replace {OTC_AUTH_VERSION} and {YOUR_PLATFORM} in the example below with the version you want to download and the platform you want to download it for.
```shell
curl -OL https://github.com/iits-consulting/otc-auth/releases/download/{OTC_AUTH_VERSION}/otc-auth_{YOUR_PLATFORM}.tar.gz
tar -xf otc-auth_{YOUR_PLATFORM}.tar.gz
sudo mv otc-auth /usr/local/bin/otc-auth                                                                                                                                                                                                                                                                            1
```

### MacOS
We recommend using [our brew](https://github.com/iits-consulting/homebrew-tap) tap to install otc-auth. You can get brew from [brew.sh](https://brew.sh)

```shell
brew tap iits-consulting/homebrew-tap
brew trust --formula iits-consulting/tap/otc-auth
brew install otc-auth
```

If you don't want to use brew, feel free to download the binary for your system from the [releases page](https://github.com/iits-consulting/otc-auth/releases). Remember to add it to your PATH!

### Windows/Other

Download the binary for your system from the [releases page](https://github.com/iits-consulting/otc-auth/releases).
Unpack the binary, add it to your PATH and you are good to go!

## Login

Use the `login` command to retrieve an unscoped token either by logging in directly with the Service Provider or through
an IdP. You can see the help page by entering `login --help` or `login -h`. There are three log in
options (`iam`, `idp-saml`, and `idp-oidc`) and one of them must be provided.

### Service Provider Login (IAM)

To log in directly with the Open Telekom Cloud's IAM, you will have to supply the domain name you're attempting to log
in to (usually starting with "OTC-EU", following the region and a longer identifier), your username and password.

```bash
otc-auth login iam --os-username <username> --os-password <password> --os-domain-name <domain_name> --region <region>
```

Additionally, it is possible to use MFA if needed. In this case, both
arguments `--os-user-id` and `--totp`, are required (with `--os-user-id` replacing `--os-username`). 
The user id can be obtained in the "My Credentials" page on the OTC.

```bash
otc-auth login iam --os-password <password> --os-domain-name <domain_name> --os-user-id <user_id> --totp <6_digit_token> --region <region>
```

The OTP Token is 6-digits long and refreshes every 30 seconds. For more information on MFA please refer to
the [OTC's documentation](https://docs.otc.t-systems.com/en-us/usermanual/iam/iam_10_0002.html).

### Identity Provider Login (IdP)

You can log in with an external IdP using either the `saml` or the `oidc` protocols. In both cases you will need to
specify the authorization URL, the name of the Identity Provider (as set on the OTC), as well as username and password
for the SAML login and client id (and optionally client secret) for the OIDC login flow.

#### External IdP and SAML

The SAML login flow is SP initiated and requires you to send username and password to the SP. The SP then authorizes you
with the configured IdP and returns either an unscoped token or an error, if the user is not allowed to log in.

```bash
otc-auth login idp-saml --os-username <username> --os-password <password> --idp-name <idp_name> --idp-url <authorization_url> --os-domain-name <os_domain_name> --region <region>
```

At the moment, no MFA is supported for this login flow.

#### External IdP and OIDC

The OIDC login flow is user initiated and will open a browser window with the IdP's authorization URL for the user to
log in as desired. This flow does support MFA (this requires it to be configured on the IdP). After being successfully
authenticated with the IdP, the SP will be contacted with the corresponding credentials and will return either an
unscoped token or an error, if the user is not allowed to log in.

```bash
otc-auth login idp-oidc --idp-name <idp_name> --idp-url <authorization_url> --client-id <client_id> --os-domain-name <os_domain_name> --region <region> [--client-secret <client_secret>]
```

The argument `--client-id` is required, but the argument `--client-secret` is only needed if configured on the IdP.

#### Service Account via external IdP and OIDC

If you have set up your IdP to provide service accounts then you can utilize service account with `otc-auth` too. Make
also sure that the IdP is correctly configured in the OTC Identity and Access Management. Then run the `otc-auth` as
follows:

```bash
otc-auth login idp-oidc \
    --idp-name NameOfClientInIdp \
    --idp-url IdpAuthUrl \
    --os-domain-name YourDomainName \
    --region YourRegion \
    --client-id NameOfIdpInOtcIam \
    --client-secret ClientSecretForTheClientInIdp \
    --service-account
```

#### Staying logged in without the browser

After a login with OIDC, `otc-auth` keeps the refresh token your identity provider returned in the keychain
of your operating system (macOS Keychain, Secret Service on Linux, Credential Manager on Windows), together
with the identity provider, client and scopes it was issued for. It is never written to `.otc-auth-config`
and never sent to another identity provider. The next `otc-auth login idp-oidc` uses it to log in silently
and only asks you to log in when that fails, also when `--overwrite-token` is set. A login with another
identity provider, another client or other scopes asks you to log in once more. An identity provider that
is reached without HTTPS (other than on localhost) never gets a refresh token, and none is stored for it.

How long this works depends on your identity provider: the refresh token usually lives as long as your
single sign-on session. For a login that survives the session, add `offline_access` to `--oidc-scopes`
(the client must allow it); with Keycloak's defaults it then stays valid as long as it is used at least
once every 30 days.

The cloud sometimes rejects a valid ID token with status 400 ("Request parameter 'id token' is invalid") and accepts
the same one a moment later. `otc-auth` therefore repeats the token exchange up to 3 more times, waiting 1, 2 and 3
seconds, before it fails.

| Flag | Environment variable | Effect |
|------|----------------------|--------|
| `--non-interactive` | `OS_NON_INTERACTIVE` | Never ask a person to log in, also not with `--device-code`. Meant for scripts and unattended jobs, see the exit codes below. |
| `--no-refresh` | `OS_NO_REFRESH` | Always ask a person to log in; neither use nor store a refresh token. Can't be combined with `--non-interactive`. |
| `--device-code` | `OS_DEVICE_CODE` | Log in with a link and a code instead of a browser on this machine, see below. |

Exit codes of `otc-auth login idp-oidc --non-interactive`:

| Code | Meaning |
|------|---------|
| `0` | Logged in silently. |
| `78` | A person has to log in: there is no stored refresh token, or the identity provider no longer accepts it. |
| `2` | Anything else, for example the identity provider or the keychain can't be reached. A stored refresh token is kept. |
| `1` | Wrong usage, for example an environment variable with a value that its flag doesn't accept. |

`otc-auth login remove` revokes the stored refresh token of that domain at the identity provider that issued
it and deletes it. If the client has a secret, pass `--client-secret`, otherwise the identity provider
refuses the revocation and you get a warning. The secret is not read from `CLIENT_SECRET` here, so that one
you exported for another login can't reach this one's identity provider. If the token can't be deleted, for
example because the keychain is locked, the command says so and exits with code `2`. Without a usable
keychain (for example in CI) nothing is stored, every login is interactive as before, and `login remove`
prints a warning that it couldn't look for a token.

#### Logging in without a browser on this machine

With `--device-code`, `otc-auth` prints a link and a code instead of opening a browser. Open the link on any
device, for example your phone, and log in there; `otc-auth` continues as soon as you are done. This is the
OAuth 2.0 device authorization grant, which has to be enabled for the client at your identity provider
(Keycloak: "OAuth 2.0 Device Authorization Grant" in the client's capability config). Only enable it where
you need it, as it lets anyone who can talk a user into opening such a link log in as that user: never
confirm a code that you did not request yourself. A separate client without `offline_access` keeps what
such a login can do short-lived.

#### Config file location

`.otc-auth-config` lives in your home directory. Use `--config-dir` or `OS_CONFIG_DIR` to keep it somewhere
else, for example one directory per customer when you work on several domains at the same time; the
directory is created if it doesn't exist. The file is replaced in one step and guarded by a lock file next
to it, so a parallel `otc-auth` run never reads a half-written file. Two runs that change the same file at
the same moment can still overwrite each other's change.

### OIDC Scopes

The OIDC scopes can be configured if required. To do so simply provide one of the following two when logging in
with `idp-oidc`:

- provide the flag `--oidc-scopes pleasePut,HereAll,YourScopes,WhichYouNeed`
- provide the environment variable `export OIDC_SCOPES="pleasePut,HereAll,YourScopes,WhichYouNeed"`

The default value is `openid,profile,roles,name,groups,email`

### Remove Login

Clouds are differentiated by their identifier `--os-domain-name`. To delete a cloud, use the `remove` command.

```bash
otc-auth login remove --os-domain-name <os_domain_name> --region <region>
```

## List Projects

It is possible to get a list of all projects in the current cloud. For that, use the following command.

```bash
otc-auth projects list
```

## Cloud Container Engine

Use the `cce` command to retrieve a list of available clusters in your project and/or get the remote kube configuration
file. You can see the help page by entering `cce --help` or `cce -h`.

To retrieve a list of clusters for a project use the following command. The project name will be checked against the
ones in the cloud at the moment of the request.
If the desired project isn't found, you will receive an error message.

```bash
otc-auth cce list --os-domain-name <os_domain_name> --region <region> --os-project-name <project_name>
```

To retrieve the remote kube configuration file (and merge it to your local one) use the following command:

```bash
otc-auth cce get-kube-config --os-domain-name <os_domain_name> --region <region> --os-project-name <project_name> --cluster <cluster_name>
```

You could also pass the `--days-valid` argument to set the period of days the configuration will be valid for, with the
default being 7 days. The `-s` or `--server` argument could also be used to override the *server* attribute in the
config generated.

## Manage Access Key and Secret Key Pair

You can use the OTC-Auth tool to download permanent AK/SK pairs directly from the OTC. A file called "ak-sk-env.sh" will
be created in the current directory. The file contains four environment variables.

```bash
otc-auth access-token create --os-domain-name <os_domain_name>
```

If a temporary AK/SK pair is needed instead, use the following command:

```bash
otc-auth temp-access-token create --os-domain-name <os_domain_name> -t <lifetime in seconds>
```

This will generate a temporary AK/SK pair (valid for 15m by default, if the `-t` argument is not given), saved to "
ak-sk-env.sh".
The file will contain five environment variables.

The "ak-sk-env.sh" file must then be `source`-ed before you can start using the environment variables.

## Openstack Integration

The OTC-Auth tool is able to generate the clouds.yaml config file for openstack. With this file it is possible to
reuse the clouds.yaml with terraform.

If you execute this command

```bash
otc-auth openstack config-create
```

It will create a cloud config for every project which you have access to and generate a scoped token. After that it
overrides
the clouds.yaml (by default: ~/.config/openstack/clouds.yaml) file.

## Environment Variables

The OTC-Auth tool also provides environment variables for all the required arguments. For the sake of compatibility,
they are aligned with the Open Stack environment variables (starting with OS).

| Environment Variable  | Argument                  | Short | Description                                   |
|-----------------------|---------------------------|:-----:|-----------------------------------------------|
| CLIENT_ID             | `--client-id`             |  `c`  | Client id as configured on the IdP            |
| CLIENT_SECRET         | `--client-secret`         |  `s`  | Client secret as configured on the IdP        |
| CLUSTER_NAME          | `--cluster`               |  `c`  | Cluster name on the OTC                       |
| OS_DOMAIN_NAME        | `--os-domain-name`        |  `d`  | Domain Name from OTC Tenant                   |
| REGION                | `--region`                |  `r`  | Region code for the cloud (eu-de for example) |
| OS_PASSWORD           | `--os-password`           |  `p`  | Password (iam or idp)                         |
| OS_PROJECT_NAME       | `--os-project-name`       |  `p`  | Project name on the OTC                       |
| OS_USER_ID            | `--os-user-id`            |  N/A  | User id from OTC Tenant                       |
| OS_USERNAME           | `--os-username`           |  `u`  | Username (iam or idp)                         |
| IDP_NAME              | `--idp-name`              |  `i`  | Identity Provider name (as configured on OTC) |
| IDP_URL               | `--idp-url`               |  N/A  | Authorization endpoint on the IDP             |
| SKIP_TLS_VERIFICATION | `--skip-tls-verification` |  N/A  | Skips TLS Verification                        |
| OS_CONFIG_DIR         | `--config-dir`            |  N/A  | Directory that holds `.otc-auth-config`       |
| OS_NON_INTERACTIVE    | `--non-interactive`       |  N/A  | Never ask a person to log in (OIDC)           |
| OS_NO_REFRESH         | `--no-refresh`            |  N/A  | Neither use nor store a refresh token (OIDC)  |
| OS_DEVICE_CODE        | `--device-code`           |  N/A  | Log in with a link and a code (OIDC)          |

## Auto-Completions

You install the auto completions for your shell by running. Please follow the instructions by
running `otc-auth completion --help` in your terminal.

## Debugging

Is something not working the way you've expected? otc-auth uses [glog](https://pkg.go.dev/github.com/golang/glog) for logging with all info output at log-level 1.
In the following example, we'd like to have the logs from the OIDC login command be saved to our current directory:

```bash
otc-auth login idp-oidc -v 1 --log_dir .
```

We could also just print the logs to stderr instead of writing them to a file:

```bash
otc-auth login idp-oidc -v 1 --logtostderr=true
```

The more advanced logging features (like logging to both a file and stderr, emitting a stack trace at a specific line, buffering log messages and more) 
are described in the [glog documentation](https://pkg.go.dev/github.com/golang/glog#pkg-overview).

Need a stacktrace? `-v 2` and higher will also print a stacktrace when something breaks.
