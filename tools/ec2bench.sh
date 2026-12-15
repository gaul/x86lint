#!/bin/bash
# ec2bench.sh: run a static benchmark binary (normally tools/ubench) on a
# list of EC2 instance types and collect each one's output, to measure a
# rewrite on cores no local machine has. See tools.md.
#
#   tools/ec2bench.sh [-r REGION] [-o DIR] [-m MINUTES] [-s] BINARY TYPE... [-- ARGS...]
#   tools/ec2bench.sh [-r REGION] -k
#
# Each TYPE gets one instance (repeat a type for a second host). ARGS go to
# the binary. Results land in DIR (default ./ec2bench-<time>):
#   <n>-<type>.txt    the binary's output
#   <n>-<type>.info   instance id, zone, AMI, /proc/cpuinfo's first CPU, lscpu
#
# Nothing outlives the run. Every instance schedules its own power-off
# MINUTES after boot (default 30) and is launched to terminate, not stop, on
# power-off, so a crashed or interrupted run still stops billing; on exit
# the script terminates its instances and deletes the key pair and security
# group it created. -k terminates any instance an earlier run left behind
# (tagged ec2bench) and lists leftover key pairs and security groups.
#
# Needs the AWS CLI with credentials allowed to run and terminate instances,
# import key pairs and manage security groups in the region's default VPC,
# plus ssh, scp and curl. Instances are Amazon Linux 2023, on-demand unless
# -s asks for spot. Cost is per second with a one-minute minimum: a .large
# for the few minutes a run takes is under a cent.
set -euo pipefail

REGION=${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}
MINUTES=30
OUT=
SPOT=0
KILL=0

usage() {
	sed -n '6,7p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-2}"
}

while getopts "r:o:m:skh" opt; do
	case $opt in
	r) REGION=$OPTARG ;;
	o) OUT=$OPTARG ;;
	m) MINUTES=$OPTARG ;;
	s) SPOT=1 ;;
	k) KILL=1 ;;
	h) usage 0 ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))

awsr() { aws --region "$REGION" --output text "$@"; }

if [ "$KILL" = 1 ]; then
	ids=$(awsr ec2 describe-instances \
		--filters Name=tag-key,Values=ec2bench \
		Name=instance-state-name,Values=pending,running,stopping,stopped \
		--query 'Reservations[].Instances[].InstanceId')
	if [ -n "$ids" ]; then
		echo "terminating: $ids"
		# shellcheck disable=SC2086
		awsr ec2 terminate-instances --instance-ids $ids >/dev/null
	else
		echo "no ec2bench instances running in $REGION"
	fi
	awsr ec2 describe-key-pairs --filters 'Name=key-name,Values=ec2bench-*' \
		--query 'KeyPairs[].KeyName' | tr '\t' '\n' | sed 's/^/leftover key pair: /'
	awsr ec2 describe-security-groups --filters 'Name=group-name,Values=ec2bench-*' \
		--query 'SecurityGroups[].[GroupId,GroupName]' | sed 's/^/leftover security group: /'
	exit 0
fi

[ $# -ge 2 ] || usage
BIN=$1
shift
[ -x "$BIN" ] || { echo "ec2bench: $BIN is not an executable" >&2; exit 2; }
TYPES=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do
	TYPES+=("$1")
	shift
done
[ "${1:-}" = -- ] && shift
ARGS=
[ $# -gt 0 ] && ARGS=$(printf '%q ' "$@")
[ ${#TYPES[@]} -ge 1 ] || usage

STAMP=ec2bench-$(date +%Y%m%dT%H%M%S)-$$
OUT=${OUT:-$STAMP}
mkdir -p "$OUT"
LOG=$OUT/ec2bench.log
log() { echo "$(date +%T) $*" | tee -a "$LOG" >&2; }

KEY_IMPORTED=0
SG=
IDS=()

# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {
	set +e
	if [ ${#IDS[@]} -gt 0 ]; then
		log "terminating ${IDS[*]}"
		awsr ec2 terminate-instances --instance-ids "${IDS[@]}" >/dev/null
		awsr ec2 wait instance-terminated --instance-ids "${IDS[@]}"
	fi
	if [ -n "$SG" ]; then
		# The group stays in use until the instances' interfaces are gone.
		for _ in $(seq 30); do
			awsr ec2 delete-security-group --group-id "$SG" >/dev/null 2>&1 && break
			sleep 10
		done || log "could not delete security group $SG"
	fi
	[ "$KEY_IMPORTED" = 1 ] && awsr ec2 delete-key-pair --key-name "$STAMP" >/dev/null
	log "cleaned up"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

ssh-keygen -q -t ed25519 -N '' -C "$STAMP" -f "$OUT/$STAMP.key"
awsr ec2 import-key-pair --key-name "$STAMP" \
	--public-key-material "fileb://$OUT/$STAMP.key.pub" >/dev/null
KEY_IMPORTED=1

MYIP=$(curl -fsS https://checkip.amazonaws.com)
VPC=$(awsr ec2 describe-vpcs --filters Name=is-default,Values=true \
	--query 'Vpcs[0].VpcId')
[ "$VPC" != None ] || { log "no default VPC in $REGION"; exit 1; }
SUBNETS=$(awsr ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC" \
	Name=default-for-az,Values=true --query 'Subnets[].SubnetId')
SG=$(awsr ec2 create-security-group --group-name "$STAMP" --vpc-id "$VPC" \
	--description "ec2bench ssh from one address" --query GroupId)
awsr ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp \
	--port 22 --cidr "$MYIP/32" >/dev/null
AMI=$(awsr ssm get-parameter --query Parameter.Value --name \
	/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64)
log "region $REGION, AMI $AMI, ssh from $MYIP, output in $OUT"

USERDATA="#!/bin/sh
shutdown -h +$MINUTES"
MARKET=()
[ "$SPOT" = 1 ] && MARKET=(--instance-market-options \
	'MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate}')

# Not every type is offered in every zone: try each default subnet in turn.
launch() {
	local type=$1 name=$2 subnet id
	for subnet in $SUBNETS; do
		if id=$(awsr ec2 run-instances --image-id "$AMI" \
			--instance-type "$type" --key-name "$STAMP" \
			--security-group-ids "$SG" --subnet-id "$subnet" \
			--associate-public-ip-address \
			--instance-initiated-shutdown-behavior terminate \
			--user-data "$USERDATA" "${MARKET[@]}" \
			--tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$name},{Key=ec2bench,Value=$STAMP}]" \
			--query 'Instances[0].InstanceId' 2>>"$LOG"); then
			echo "$id"
			return 0
		fi
	done
	return 1
}

SSH_OPTS=(-F /dev/null -i "$OUT/$STAMP.key" -o IdentitiesOnly=yes -o BatchMode=yes
	-o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$OUT/$STAMP.known_hosts"
	-o ConnectTimeout=5 -o ServerAliveInterval=15 -o LogLevel=ERROR)

bench() {
	local id=$1 name=$2 ip
	awsr ec2 wait instance-running --instance-ids "$id"
	ip=$(awsr ec2 describe-instances --instance-ids "$id" \
		--query 'Reservations[0].Instances[0].PublicIpAddress')
	for _ in $(seq 60); do
		ssh "${SSH_OPTS[@]}" "ec2-user@$ip" true 2>/dev/null && break
		sleep 5
	done
	scp -q "${SSH_OPTS[@]}" "$BIN" "ec2-user@$ip:ubench"
	{
		echo "instance: $id"
		awsr ec2 describe-instances --instance-ids "$id" --query \
			'Reservations[0].Instances[0].[InstanceType,Placement.AvailabilityZone,ImageId]'
		ssh "${SSH_OPTS[@]}" "ec2-user@$ip" \
			"uname -a; awk '/^\$/{exit} {print}' /proc/cpuinfo; lscpu"
	} >"$OUT/$name.info" 2>&1
	log "$name: running on $ip"
	# shellcheck disable=SC2029
	ssh "${SSH_OPTS[@]}" "ec2-user@$ip" "sudo nice -n -20 ./ubench $ARGS" \
		>"$OUT/$name.txt" 2>&1
	log "$name: done, $(grep -m1 '^# cpu:' "$OUT/$name.txt" || echo 'no cpu line')"
	awsr ec2 terminate-instances --instance-ids "$id" >/dev/null
}

n=0
NAMES=()
for type in "${TYPES[@]}"; do
	n=$((n + 1))
	name=$n-$type
	if ! id=$(launch "$type" "$STAMP-$name"); then
		log "$name: launch failed (see $LOG)"
		continue
	fi
	IDS+=("$id")
	NAMES+=("$name")
	log "$name: launched $id"
done

PIDS=()
for i in "${!IDS[@]}"; do
	bench "${IDS[$i]}" "${NAMES[$i]}" &
	PIDS+=($!)
done
status=0
for i in "${!PIDS[@]}"; do
	wait "${PIDS[$i]}" || { log "${NAMES[$i]}: failed"; status=1; }
done
exit $status
