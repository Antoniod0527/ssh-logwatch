# ssh-logwatch

Small Python script that reads a Linux `auth.log` and tells you which IPs are brute forcing SSH.

I wrote this after looking at the logs on my homelab box and realizing I had no quick way to tell normal logins apart from someone trying a list of passwords. It counts failed logins per IP, shows which usernames they tried, and calls out the worst case: an IP that failed a bunch of times and then got in.

No dependencies, just Python 3.

## Usage

```
python3 logwatch.py /var/log/auth.log
python3 logwatch.py sample/auth.log --threshold 3 --csv report.csv
```

`--threshold` is how many failed logins it takes to flag an IP (default is 5). `--csv` saves the results too.

On most distros you'll need `sudo` to read the real auth.log.

## Example

Running it on the sample log in this repo:

```
$ python3 logwatch.py sample/auth.log
IP               FAILS  USERS  FIRST            LAST
203.0.113.45         6      4  Dec  9 14:01:02  Dec  9 14:01:19
198.51.100.7         5      1  Dec  9 14:22:33  Dec  9 14:22:50

!! 198.51.100.7 logged in as 'pi' at Dec  9 14:22:55 after 5 failed attempts
```

The first IP is a typical scanner trying common usernames like admin, test, and oracle. The second one is worse. It guessed the password for the `pi` account and got in, which is exactly why default Raspberry Pi credentials are a problem.

(The IPs in the sample are from the ranges reserved for documentation, so they're not real.)

## Tests

```
python3 -m pytest
```

## How I'd use this for real

- Run it on a cron job and email yourself the CSV
- Feed the flagged IPs into fail2ban or a firewall block list
- Better fix: turn off password login for SSH completely and only allow keys

## What's next

- Support journalctl output since some distros don't write auth.log anymore
- Group IPs by subnet to catch scanners that rotate addresses
