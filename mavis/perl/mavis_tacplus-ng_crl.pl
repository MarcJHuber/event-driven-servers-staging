#!/usr/bin/env perl
# $Id$
#
# mavis_tacplus-ng_crl.pl
# (C)2025 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# MAVIS backend for checking CRL status, suitable for tac_plus-ng only.
#
# Requires initialization and regular updates with --update ...
#

=pod

  # Usage:

  mavis module = external {
        exec = /usr/local/lib/mavis/mavis_tacplus-ng_crl.pl mavis_tacplus-ng_crl.pl "--basedir=/var/tac_plus-ng/crl"
        script out {
                if ($TYPE == "TACPLUS" && $TACTYPE == "CRL" && !defined $RESULT) {
                        set $RESULT = "ACK"
                        return
                }
        }
  }

  # The module answers FAIL for a revoked certificate, for a certificate
  # that it cannot identify, and for each certificate when it cannot use
  # the directory. A certificate of an issuer without an update passes.

  # or just:

  tls crl-dir = /var/tac_plus-ng/crl

=cut

use lib '/usr/local/lib/mavis/';
use strict;
use Mavis;
use Errno qw(EEXIST ENOENT);
use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
use Getopt::Long;
use IPC::Open3;

$| = 1;

my $BASEDIR = undef;
my $update = undef;
my $openssl = "/usr/bin/openssl";
my $ca = undef;

my $options_ok = GetOptions(
	"basedir=s" => \$BASEDIR,
	"update" => \$update,
	"openssl=s" => \$openssl,
	"ca=s" => \$ca,
);

$BASEDIR = $ENV{'BASEDIR'} unless defined $BASEDIR;	# --basedir first

die "Usage: $0 --basedir=<dir> [--update [--openssl=<openssl_bin>] [--ca=<ca_cert_pem>] <crl_url>]\n"
	. "(the environment variable BASEDIR can give the directory)\n"
	if !$options_ok || ($#ARGV != 0 && $update) || ($#ARGV > -1 && !$update) || !defined($BASEDIR) || $BASEDIR eq "";

if ($update) {
	require LWP::Simple;	# only --update needs it
	my $der = LWP::Simple::get($ARGV[0]);
	die "Could not retrieve $ARGV[0]\n" unless defined $der;

	use Symbol 'gensym';
	if (defined $ca) {
		my $pid = open3(my $chld_in, my $chld_out, my $chld_err = gensym,
			$openssl, 'crl', '-inform', 'der', '-CAfile', $ca, '-noout');

		print $chld_in $der;
		close $chld_in;
		while (<$chld_out>) {
			print $_;
		}
		close $chld_out;
		my $verified = 0;
		while (<$chld_err>) {
			print STDERR $_;
			$verified = 1 if /^verify OK$/;
		}
		close $chld_err;
		waitpid($pid, 0);
		# OpenSSL 3.0 prints "verify failure" and exits with 0
		die "$ca does not verify the CRL\n" if $? != 0 || !$verified;
	}

	my $pid = open3(my $chld_in, my $chld_out, my $chld_err = gensym,
		$openssl, 'crl', '-inform', 'der', '-text', '-noout');

	print $chld_in $der;
	close $chld_in;

	my $aki = undef;
	my $dir = undef;
	my $failed = undef;

	while (<$chld_out>) {
		chomp;
		if (!defined($aki) && /^\s+X509v3 Authority Key Identifier:/) {
			$aki = lc <$chld_out>;
			$aki =~ s/\s+//g;
			$aki =~ s/^keyid://;	# OpenSSL 1.1.1, or an AKI with issuer and serial
			die "Cannot read the authority key identifier of the CRL\n" unless $aki =~ /^[0-9a-f]{2}(:[0-9a-f]{2})*$/;
			$aki =~ s/://g;
			$dir = $aki;
			for my $d ($BASEDIR, "$BASEDIR/$dir") {
				die "Cannot make $d: it is a link\n" if $d ne $BASEDIR && -l $d;
				next if mkdir($d, 0755);
				my $err = "$!";	# -d can change $!
				-d $d or die "Cannot make $d: $err\n";
			}
		} elsif (defined $dir && /^\s+Serial Number: -?([0-9A-F]+)(\\?)\s*$/) {	# the daemon sends a serial without its sign
			my ($serial, $more) = (lc $1, $2);
			while ($more) {	# openssl wraps a serial after 35 bytes
				my $next = <$chld_out>;
				die "Cannot read a serial number of the CRL\n" unless defined $next && $next =~ /^([0-9A-F]+)(\\?)\s*$/;
				$serial .= lc $1;
				$more = $2;
			}
			my $file = "$BASEDIR/$dir/$serial";
			# O_EXCL does not follow a link; an existing regular file stays as it is
			if (sysopen(my $T, $file, O_WRONLY | O_CREAT | O_EXCL, 0644)) {
				close $T;
			} else {
				my ($err, $exists) = ("$!", $! == EEXIST);
				$failed //= "Cannot make $file: $err\n" unless $exists && lstat($file) && -f _;	# make the other files first
			}
		}
	}
	close $chld_out;
	while (<$chld_err>) {
		print STDERR $_;
	}
	close $chld_err;
	waitpid($pid, 0);
	die "$openssl crl failed\n" if $? != 0;
	die "The CRL has no authority key identifier\n" unless defined $dir;
	die $failed if defined $failed;

	exit 0;
}

my $in;

$/ = "\n=\n";

my @V;

while ($in = <>) {
	my ($a, $result);

	@V = ();
	$result = MAVIS_DOWN;

	chomp $in;

	foreach $a (split (/\n/, $in)) {
		next unless $a =~ /^(\d+) (.*)$/;
		$V[$1] = $2;
	}

	goto bye if (defined $V[AV_A_TYPE] && $V[AV_A_TYPE] ne AV_V_TYPE_TACPLUS);
	# crl backend = mavis sends each certificate check as a CRL request
	goto bye if ($V[AV_A_TACTYPE] ne AV_V_TACTYPE_CRL);
	goto bye if (!defined($V[AV_A_CERTDATA]));

	# CERTDATA is name="value",name="value"...; a value has no quote
	my (%cd, %seen);
	my $certdata = $V[AV_A_CERTDATA];
	my $unreadable = 0;
	while ($certdata =~ /\G([A-Za-z0-9_-]+)="([^"]*)"(,|$)/gc) {
		my ($name, $value, $sep) = ($1, $2, $3);
		# the daemon writes each of these fields once; an empty value is no value
		$unreadable = 1 if $seen{$name}++ && $name =~ /^(issueraki|issuer|serial)$/;
		$cd{$name} = $value if $value ne "";
		last if $sep eq "";
	}
	$unreadable = 1 if pos($certdata) != length($certdata);

	# none of these fields: no certificate (for example a PSK identity or a raw public key)
	goto bye unless $unreadable || $seen{serial} || $seen{issuer} || $seen{issueraki};
	$unreadable = 1 unless defined $cd{serial};

	# RFC 5280 4.2.1.1: conforming CAs put the AKI key identifier into the certificates that they issue
	$unreadable = 1 unless defined $cd{issueraki};

	# a certificate that the module cannot identify or check does not pass; ENOENT: no revocation file
	if ($unreadable || !-d $BASEDIR || -e "$BASEDIR/$cd{issueraki}/$cd{serial}" || $! != ENOENT) {
		$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
		$result = MAVIS_FINAL;
		goto bye;
	}

bye:
	my ($out) = "";
	for (my $i = 0; $i <= $#V; $i++) {
		if (defined $V[$i]) {
			$V[$i] =~ tr/\n/\r/;
			$V[$i] =~ s/\0//g;
			$out .= sprintf ("%d %s\n", $i, $V[$i]);
		}
	}
	$out .= sprintf ("=%d\n", $result);
	print $out;
}

# vim: ts=4
