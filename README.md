\# Cloud-Based Honeypot Intrusion Detection System



\## Overview

This project is a cloud security honeypot built using AWS services and Docker. It simulates vulnerable services to detect and analyze malicious activity such as SQL injection attempts in real time.



\## Features

\- Docker-based honeypot deployment on EC2

\- Real-time attack monitoring

\- SQL injection detection using Lambda

\- CloudWatch log analysis and metrics

\- SNS email alerts for security events



\## Architecture

Attacker → EC2 Honeypot → CloudWatch Logs → Lambda Analysis → SNS Alerts + Metrics



\## Technologies Used

\- AWS EC2

\- AWS Lambda

\- Amazon CloudWatch

\- Amazon SNS

\- Docker 

\- Flask and Nginx 



\## Project Structure

\- Lambda/ → log processing and detection logic

\- Docker/ → container setup

\- Honeypot\_web/ → web application code

\- Documentation/ → detailed steps, analysis and security testing



\## How It Works

1\. Attacker sends requests to honeypot

2\. Logs are stored in CloudWatch

3\. Lambda function analyzes logs and calculates risk score

4. SNS sends alert notifications

5. Metrics are stored and displayed on CloudWatch dashboard for visualization



\## Security Note

No AWS credentials or sensitive data are included in this repository.

