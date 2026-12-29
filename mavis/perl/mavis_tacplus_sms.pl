#!/usr/bin/env perl
#
# mavis_tacplus_sms.pl
# (C)2001-2009 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# Sample SMS OTP backend for libmavis_external.so. Implements
# two-factor authentication with OTP notification via SMS.

# Test input: Phase 1: Retrieve challenge
# 0 TACPLUS
# 4 $USER
# 14 1.2.3.4
# 49 CHAL
# =
#
# Test input: Phase 2: Authenticate
# 0 TACPLUS
# 4 $USER
# 8 $PASS
# 14 1.2.3.4
# 49 AUTH
# =


use lib '/usr/local/lib/mavis/';

use strict;
use Mavis;
use Digest::MD5 qw(md5_hex);
use POSIX qw(strftime);
use Fcntl qw(:mode :flock O_RDWR O_CREAT);

# the code directory and the code files get their modes when they are made, also if the parent has umask 0777
my $umask = umask(077);
# over the file size limit a write fails and the script empties the code file: no signal ends it before that
my $xfsz = $SIG{XFSZ} // 'DEFAULT';
$SIG{XFSZ} = 'IGNORE';

# This is where OTP data is stored. Please use a safer location:
my $base = "/tmp/sms-otp/"; # FIXME
$base = $ENV{'SMS_OTP_DIR'} if exists $ENV{'SMS_OTP_DIR'};

# The OT password will be valid for $otp_window seconds only:
my $otp_window = 120;

# The password is expected to be >= $otp_len characters, where the first
# $otp_len chars represent the OTP, and the remainder is the password (PIN)
# for a downstream module (PAM, for example).
#
# The downstream module may choose to omit the passwort check, if
# supported and configured accordingly.
my $otp_len = 6;

# After this number of wrong codes the code is removed, and the next challenge sends a new code:
my $otp_tries = 3;

my $sendmail = "/usr/sbin/sendmail";
$sendmail = $ENV{'SENDMAIL'} if exists $ENV{'SENDMAIL'};

# Random bytes from the kernel. Perl's rand() is no source for one-time codes or salts:
# drand48() with a 32-bit seed, so a few outputs give away the next ones.
sub random_bytes($) {
	my $n = shift;
	open(my $fh, '<:raw', '/dev/urandom') or die "/dev/urandom: $!\n";
	my $got = read($fh, my $buf, $n);
	close($fh);
	die "/dev/urandom: short read\n" unless defined($got) && $got == $n;
	return $buf;
}

sub sms_send($$$) {
	my ($user, $serial, $secret) = @_;
# FIXME: Send a SMS with serial and secret to the user's mobile number.
# FIXME: It's up to you and your SMS provider on how exactly this works.

# FIXME: return undef if mobile number not known

# FIXME: For testing, but possibly reusable:

	my $SM;
	# the mail program gets the umask and the SIGXFSZ action of the parent
	umask($umask);
	local $SIG{XFSZ} = $xfsz;
	# its output goes to stderr: stdout of the script is for MAVIS answers
	my $opened = open($SM, "|exec >&2; $sendmail -t");
	umask(077);
	$opened or return undef;
	print $SM <<EOT;
From: root\@localhost
To: root\@localhost
Subject: OTP for user $user

Serial: $serial
OTP: $secret
EOT
	close ($SM) or return undef;

	1;	# undef: failure, defined: success
}

# The code directory: made with mode 0700, and refused unless the back-end user owns it with mode 0700 (and maybe the
# setgid bit, which a new directory can get from its parent: it gives no access).
# A symbolic link is refused too.
sub otp_dir_ok () {
	(my $dir = $base) =~ s{/+$}{};
	$dir = "/" if $dir eq "";
	chmod(0700, $dir) if !-e $dir && !-l $dir && mkdir($dir, 0700);
	my @st = lstat($dir);
	return 1 if @st && S_ISDIR($st[2]) && $st[4] == $> && (S_IMODE($st[2]) & ~S_ISGID) == 0700;
	print STDERR "mavis_tacplus_sms.pl: $dir is not a directory of uid $> with mode 0700\n";
	return 0;
}

# The code file, opened and locked; undef if there is none (and $create is false), or if it is locked and $nowait is
# true. Each change of a code file is done with its lock held, so a locked file that has no link was removed: open it again.
sub open_code_file($$;$) {
	my ($file, $create, $nowait) = @_;
	for (1 .. 5) {
		my $F;
		sysopen($F, $file, O_RDWR | ($create ? O_CREAT : 0), 0600) or return undef;
		chmod(0600, $F) if $create;	# also with a default ACL that takes the write bit
		return $F if flock($F, LOCK_EX | ($nowait ? LOCK_NB : 0)) && (stat($F))[3];
		close $F;
	}
	return undef;
}

sub read_code_file($) {
	my $F = shift;
	my %v;
	local $/ = "\n";
	seek($F, 0, 0);
	while (my $in = <$F>) {
		$v{$1} = $2 if $in =~ /^(\w+)=(.+)$/;
	}
	return %v;
}

# true if the file has the new text
sub write_code_file($%) {
	my ($F, %v) = @_;
	select((select($F), $| = 1)[0]);
	return seek($F, 0, 0) && truncate($F, 0) && print $F map { "$_=$v{$_}\n" } sort keys %v;
}

my $cleanup_count = 0;

sub cleanup () {
	return unless otp_dir_ok();
	my $DIR;
	opendir($DIR, $base) || die;
	my @entries = grep { /^[0-9a-f]{64}\z/ } readdir($DIR);	# \z: no newline at the end
	closedir($DIR);

	my $now = time;
	for my $entry (@entries) {
		# a file in use is not expired
		my $F = open_code_file("$base/$entry", 0, 1) or next;
		my @st = stat($F);
		unlink "$base/$entry" if S_ISREG($st[2]) && ($st[9] + $otp_window < $now);
		close $F;
	}
}

sub get_otp_serial($$) {
	return undef unless otp_dir_ok();

	my $user = $_[0];
	my $remote_ip = $_[1];

	my $file = "$base/" . md5_hex($user) . md5_hex($remote_ip);
	my $F = open_code_file($file, 1) or return undef;
	my %v = read_code_file($F);
	if (defined($v{expires}) && ($v{expires} >= time) && defined($v{serial}) && defined($v{hash})) {
		close $F;
		return $v{serial};
	}

	my $serial = strftime "%Y%m%d%H%M%S", localtime;
	my $secret = "";
	while (length($secret) < $otp_len) {
		my $byte = ord(random_bytes(1));
		$secret .= $byte % 10 if $byte < 250;	# 250 = 25 * 10: no digit more likely than another
	}

	my $sent = sms_send($user, $serial, $secret)
		&& write_code_file($F, serial => $serial, hash => md5_hex($secret), expires => time + $otp_window);
	unless ($sent) {
		write_code_file($F);	# a failed write can leave a part of the record
		unlink $file;
	}
	close $F;

	return $sent ? $serial : undef;
}

sub sms_challenge($$){
	my $serial = get_otp_serial($_[0], $_[1]);
	return defined($serial) ? "SMS serial is $serial" : undef;
}

sub sms_verify($$$){
	my $user = $_[0];
	my $pin = $_[1];
	my $remote_ip = $_[2];

	if (defined($pin) && otp_dir_ok()) {
		my $file = "$base/" . md5_hex($user) . md5_hex($remote_ip);
		# a code is good for one login, and for $otp_tries wrong codes
		my $F = open_code_file($file, 0);
		if ($F) {
			my %v = read_code_file($F);
			my $ok = defined($v{expires}) && ($v{expires} >= time) && defined($v{hash}) && (md5_hex($pin) eq $v{hash});
			my $last = $ok || ++$v{tries} >= $otp_tries;
			# the last check empties the file with the lock held: the code is gone also if unlink fails
			my $saved = write_code_file($F, $last ? () : %v);
			write_code_file($F) unless $saved;	# a failed write can leave a part of the record
			unlink $file if $last || !$saved;
			close $F;
			return 0 if $ok && $saved;
		}
	}
	return 1;
}

$| = 1;

my ($in);

$/ = "\n=\n";

while ($in = <>) {
	my ($a, @V, $result);

	@V = ();
	$result = MAVIS_DEFERRED;

	chomp $in;

	foreach $a (split (/\n/, $in)) {
		next unless $a =~ /^(\d+) (.*)$/;
		$V[$1] = $2;
	}
	if (defined $V[AV_A_TYPE] && $V[AV_A_TYPE] ne AV_V_TYPE_TACPLUS) {
		$result = MAVIS_DOWN;
	}
	elsif (!defined $V[AV_A_USER]){
		$V[AV_A_USER_RESPONSE] = "User not set.";
		$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
		$result = MAVIS_FINAL;
	}
	elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_INFO){
		# this module does not answer INFO: the next module, if any, does; the result stays
		$result = MAVIS_DOWN;
	}
	elsif ($V[AV_A_USER] !~ /[-0-9a-z_]+/i && $V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH){
		# the password still has the PIN: no other module may check it
		$V[AV_A_USER_RESPONSE] = "User name not valid.";
		$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
		$result = MAVIS_FINAL;
	}
	elsif ($V[AV_A_USER] !~ /[-0-9a-z_]+/i){
		# a user name that this module cannot look up: the next module, if any, decides
		$V[AV_A_RESULT] = AV_V_RESULT_NOTFOUND;
		$result = MAVIS_DOWN;
	}
	elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH &&
		!defined $V[AV_A_PASSWORD]){
		$V[AV_A_USER_RESPONSE] = "Password not set.";
		$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
		$result = MAVIS_FINAL;
	}
	else {
		my $name = $V[AV_A_USER];

		if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH) {
			$V[AV_A_PASSWORD] =~ /^(\d{$otp_len})(.*)$/;

			my ($pin, $secret);
			$pin = $1;
			$secret = $2;
			if (!defined($pin) || sms_verify($name, $pin, $V[AV_A_IPADDR])) {
				$V[AV_A_USER_RESPONSE] = "Permission denied.";
				$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
				$result = MAVIS_FINAL;
		    } else {
				$V[AV_A_RESULT] = AV_V_RESULT_OK;
				# a one-time password must not get into the cache of the daemon
				$V[AV_A_PASSWORD_ONESHOT] = "1";
				$V[AV_A_PASSWORD] = $secret;
				$result = MAVIS_DOWN;
		    }
		} elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHAL){
			$V[AV_A_CHALLENGE] = sms_challenge($name, $V[AV_A_IPADDR]);
			if (defined $V[AV_A_CHALLENGE]) {
				$V[AV_A_RESULT] = AV_V_RESULT_OK;
			} else {
				$V[AV_A_USER_RESPONSE] = "Permission denied.";
				$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
			}
			$result = MAVIS_FINAL;
		} else {
		    $V[AV_A_USER_RESPONSE] = "Not implemented.";
			$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
			$result = MAVIS_FINAL;
		}
	}

	my ($out) = "";
	for (my $i = 0; $i <= $#V; $i++) {
		$out .= sprintf ("%d %s\n", $i, $V[$i]) if defined $V[$i];
	}
	$out .= sprintf ("=%d\n", $result);
	print $out;

	$cleanup_count++;
	cleanup() unless $cleanup_count & 0x7F;
}

cleanup();

# vim: ts=4
