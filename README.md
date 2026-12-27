# Phishing Detector

Upload an email and get a risk score from 0 to 100, with the exact reasons behind it.

- **Part 1** (`part1/`): the detector, running locally with a simple web page.
- **Part 2** (`part2/`): the same app on AWS, on two servers behind a load balancer, with a shared database. Everything is built with Terraform.

![Scan result](docs/screenshots/1-scan-result.png)

## How the score works

The detector looks for known warning signs. Each one adds points, up to 100.

| Sign | Points |
|---|---|
| Link to an IP address instead of a name | 30 |
| Link that imitates a known company | 30 |
| Link that hides its real address (`paypal.com@evil.com`) | 30 |
| Link that shows a known company but leads to another site | 30 |
| Sender that imitates a known company (`paypa1.com`) | 30 |
| Sender name of a known company with an unrelated address (`PayPal <help@randomshop.com>`) | 30 |
| Dangerous attachment (`.exe`, `.docm`...) | 30 |
| Double file extension (`invoice.pdf.exe`) | 15 |
| Uncommon domain ending (`.xyz`) | 10 |
| Suspicious wording, in English or Hebrew | 5 each |

| Score | Result |
|---|---|
| 60 to 100 | Likely phishing |
| 30 to 59 | Suspicious |
| 0 to 29 | Looks safe |

I chose rules over machine learning so that every result can be explained. One strong sign is enough for "Suspicious", but "Likely phishing" needs several signs together. The weights are my own judgment. In a real product I would tune them with real data.

## Architecture

```mermaid
flowchart TD
    U[User] -->|port 80| LB[Application Load Balancer]
    LB -->|port 5000| S1[EC2 server 1<br/>eu-north-1a]
    LB -->|port 5000| S2[EC2 server 2<br/>eu-north-1b]
    S1 -->|port 5432| DB[(RDS PostgreSQL<br/>private subnets)]
    S2 -->|port 5432| DB
    S1 -.-> SM[Secrets Manager]
    S2 -.-> SM
    S1 -.-> CW[CloudWatch<br/>logs, dashboard, alarms]
    S2 -.-> CW
    CW -.->|SNS| M[Email alert]
```

| File in `part2/terraform` | What it creates |
|---|---|
| `network.tf` | VPC, two public and two private subnets, internet gateway |
| `security.tf` | Security groups: who can talk to whom |
| `database.tf` | RDS PostgreSQL |
| `servers.tf`, `server_setup.sh` | The EC2 servers and what they run when they start |
| `code.tf` | Private S3 bucket that holds the app code |
| `permissions.tf` | IAM role for the servers, and the hash key secret |
| `load_balancer.tf` | Load balancer and health checks |
| `monitoring.tf` | Dashboard, alarms and email alerts |

## Main decisions

- **Two servers in two Availability Zones**, so a problem in one zone does not take the site down.
- **History is in RDS, not on the servers.** Both servers show the same data, and nothing is lost when a server stops.
- **The database is private.** It has no public address and accepts connections only from the servers.
- **No SSH.** There are no key pairs and port 22 is closed. If access is needed, it goes through AWS Session Manager.
- **No passwords in the code.** AWS creates the database password and keeps it in Secrets Manager.
- **Least privilege.** The servers can only read the app code and two secrets, send logs and metrics, and be managed by Systems Manager.
- **`/health` does not check the database.** If the database has a short problem, I do not want the load balancer to remove both servers.
- **The site works without the database.** If the database fails, emails are still scanned, and only the history is missing.
- **The database password is read from Secrets Manager on every connection**, because AWS changes it every 7 days.
- **No NAT Gateway and no Auto Scaling**, to keep the cost and the setup small.

## Privacy

Emails contain personal information, so the app keeps only what is needed to investigate a problem.

- The email content and file name are never stored.
- The IP address, session and file are stored as HMAC-SHA256 hashes with a secret key. It is possible to see that two scans came from the same visitor, but not who the visitor is.
- Each visitor sees only their own scans.
- Scans are deleted once they are more than 30 days old, when the next scan is saved. Logs are kept for 30 days.

## Monitoring

The CloudWatch dashboard `phishing-detector` shows healthy servers, CPU, requests to the load balancer, success and failure, and the application logs (log group `/phishing/app`).

| Alarm | When it sends an email |
|---|---|
| `phishing-server-down` | Fewer healthy servers than expected for 2 minutes |
| `phishing-errors` | 5 or more app errors in one minute |
| `phishing-log-errors` | The app wrote an error to the log, for example a database problem |
| `phishing-high-cpu` | CPU above 80% for 10 minutes |

![Application logs](docs/screenshots/7-application-logs.png)

## Availability test

I stopped one server on purpose to see what happens.

| Time | What happened |
|---|---|
| 11:47 | Both servers running, then I stopped server 1 |
| 11:48 | One request failed with a 504 error |
| 11:48 | The load balancer sent all traffic to server 2, and the site worked again |
| 11:52 | The `phishing-server-down` alarm sent an email |

The site recovered by itself in about a minute, and the scan history was still there.

The dashboard shows the drop from 2 healthy servers to 1 (times are in UTC):

![Dashboard](docs/screenshots/6-dashboard.png)

<details>
<summary>More screenshots</summary>

Before the test:
![Two servers running](docs/screenshots/2-two-servers-running.png)

Server 1 stopped:
![Server 1 stopped](docs/screenshots/3-server-1-stopped.png)

The short error:
![504 error](docs/screenshots/4-short-504-error.png)

The site after recovery, with the history:
![Site still works](docs/screenshots/5-site-still-works.png)

The alarm email:
![Alarm email](docs/screenshots/8-alarm-email.png)

</details>

## How to run

### Part 1, locally

```
cd part1
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 and upload a file from `samples/`. To use the command line instead:

```
python detector.py samples/phishing1.txt
```

### Tests

```
cd part2
python -m unittest discover tests
```

### Part 2, on AWS

You need Terraform and the AWS CLI.

1. In `part2/terraform/provider.tf`, set `allowed_account_ids` to your AWS account number.
2. Create `part2/terraform/terraform.tfvars` with the address for alerts:
   ```
   alert_email = "you@example.com"
   ```
3. Run:
   ```
   aws login
   cd part2/terraform
   terraform init
   terraform apply
   ```

It takes about 10 minutes, mostly for the database. Terraform prints the website address at the end. AWS also sends an email to confirm the alerts.

The database takes the longest, so it can be created in advance:

```
terraform apply -target=aws_db_instance.main
```

To add a server, change `server_count` in `servers.tf` and run `terraform apply` again.

To delete everything:

```
terraform destroy
```

## Known limitations

- **No HTTPS**, because it needs a domain name. Only sample emails should be uploaded.
- **Updating the code replaces both servers together**, so there are a few minutes of downtime. A rolling update would fix this.
- **The database runs in one zone.** Multi-AZ would keep it available if that zone fails, but it costs more.
- **The app uses the main database user.** A separate user with fewer permissions would be safer.
- **The list of known companies is short**, so some fake or real addresses can be classified wrongly.

## Performance

CPU was around 0.5% during the test, so small servers are enough for now. With more traffic I would first add servers, and then add ElastiCache for data that is read often, to reduce the load on the database.
