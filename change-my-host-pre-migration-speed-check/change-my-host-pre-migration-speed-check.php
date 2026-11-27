<?php
/**
 * Plugin Name:       Change My Host — Pre-Migration & Speed Check
 * Plugin URI:        https://changemyhost.com/tools/
 * Description:       Read-only pre-migration checklist and opt-in host, DNS, email (MX/SPF/DMARC), HTTPS redirect, security header, and TTFB audit.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Change My Host (BrandRap)
 * Author URI:        https://changemyhost.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       change-my-host-pre-migration-speed-check
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'CMH_MC_VERSION', '1.0.0' );
define( 'CMH_MC_TRANSIENT', 'cmh_mc_last_report' );

add_action( 'admin_menu', 'cmh_mc_register_tools_page' );

/**
 * Registers the Tools -> Host & Migration Check submenu page.
 */
function cmh_mc_register_tools_page() {
	add_management_page(
		__( 'Host & Migration Check', 'change-my-host-pre-migration-speed-check' ),
		__( 'Host & Migration Check', 'change-my-host-pre-migration-speed-check' ),
		'manage_options',
		'change-my-host-pre-migration-speed-check',
		'cmh_mc_render_page'
	);
}

/**
 * Reads local WordPress diagnostics without modifying any site data.
 *
 * @return array<string, mixed>
 */
function cmh_mc_local_diagnostics() {
	global $wpdb, $wp_version;

	$active_plugins = (array) get_option( 'active_plugins', array() );
	$theme          = wp_get_theme();
	$site_url       = home_url( '/' );
	$host           = wp_parse_url( $site_url, PHP_URL_HOST );

	$db_bytes = 0;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- read-only table status summary for admin diagnostics.
	$tables = $wpdb->get_results( 'SHOW TABLE STATUS', ARRAY_A );
	if ( is_array( $tables ) ) {
		foreach ( $tables as $row ) {
			$db_bytes += (int) ( $row['Data_length'] ?? 0 ) + (int) ( $row['Index_length'] ?? 0 );
		}
	}

	return array(
		'host'          => is_string( $host ) ? $host : '',
		'site_url'      => $site_url,
		'wp_version'    => (string) $wp_version,
		'php_version'   => PHP_VERSION,
		'php_old'       => version_compare( PHP_VERSION, '8.1.0', '<' ),
		'is_https'      => is_ssl() || 0 === strpos( $site_url, 'https://' ),
		'plugin_count'  => count( $active_plugins ),
		'theme_name'    => $theme->exists() ? $theme->get( 'Name' ) : 'Unknown',
		'db_mb'         => $db_bytes > 0 ? round( $db_bytes / 1048576, 1 ) : null,
		'wp_cron_off'   => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
	);
}

/**
 * Computes A-F grade matching changemyhost.com/audit/ when live lookup data is present.
 *
 * @param array<string, mixed> $report Decoded /api/lookup JSON.
 * @return array{grade:string, score:int, label:string, issues:array<int,string>}
 */
function cmh_mc_grade_report( $report ) {
	$score  = 100;
	$issues = array();

	$speed = is_array( $report['speed'] ?? null ) ? $report['speed'] : array();
	if ( isset( $speed['https'] ) && false === $speed['https'] ) {
		$score   -= 35;
		$issues[] = 'No valid HTTPS detected.';
	} elseif ( ! empty( $speed['https'] ) && isset( $speed['redirectsToHttps'] ) && false === $speed['redirectsToHttps'] ) {
		$score   -= 10;
		$issues[] = 'HTTP does not redirect to HTTPS.';
	}

	if ( isset( $speed['ms'] ) && is_numeric( $speed['ms'] ) ) {
		$ms = (int) $speed['ms'];
		if ( $ms > 800 ) {
			$score   -= 20;
			$issues[] = sprintf( 'Slow server response (%d ms TTFB).', $ms );
		} elseif ( $ms > 450 ) {
			$score   -= 10;
			$issues[] = sprintf( 'Moderate server response (%d ms TTFB).', $ms );
		}
	}

	$headers = is_array( $report['security']['headers'] ?? null ) ? $report['security']['headers'] : null;
	if ( is_array( $headers ) ) {
		if ( empty( $headers['hsts'] ) ) {
			$score   -= 8;
			$issues[] = 'Missing HSTS header.';
		}
		if ( empty( $headers['csp'] ) ) {
			$score   -= 5;
			$issues[] = 'Missing Content-Security-Policy header.';
		}
		if ( empty( $headers['xFrameOptions'] ) ) {
			$score   -= 4;
			$issues[] = 'Missing X-Frame-Options header.';
		}
		if ( empty( $headers['xContentTypeOptions'] ) ) {
			$score   -= 4;
			$issues[] = 'Missing X-Content-Type-Options header.';
		}
	}

	$email_name = (string) ( $report['email']['name'] ?? '' );
	$has_email  = '' !== $email_name && 'No email on this domain' !== $email_name;
	if ( $has_email ) {
		if ( preg_match( '/own or their web host|cpanel|godaddy|bluehost|hostgator|siteground|dreamhost|ionos|namecheap|hostinger/i', $email_name ) ) {
			$score   -= 8;
			$issues[] = 'Email lives on web host (back up mail before canceling hosting).';
		}
		$auth = is_array( $report['emailAuth'] ?? null ) ? $report['emailAuth'] : array();
		if ( isset( $auth['dmarc'] ) && false === $auth['dmarc'] ) {
			$score   -= 8;
			$issues[] = 'Missing DMARC record.';
		}
		if ( isset( $auth['spf'] ) && false === $auth['spf'] ) {
			$score   -= 7;
			$issues[] = 'Missing SPF record.';
		}
	}

	$wp_exposed = is_array( $report['security']['wpExposed'] ?? null ) ? $report['security']['wpExposed'] : array();
	if ( ! empty( $wp_exposed['usersApi'] ) ) {
		$score   -= 10;
		$issues[] = 'WordPress users REST API (/wp-json/wp/v2/users) is exposed.';
	}
	if ( ! empty( $wp_exposed['xmlrpc'] ) ) {
		$score   -= 5;
		$issues[] = 'xmlrpc.php is open.';
	}

	$score = max( 0, min( 100, $score ) );
	if ( $score >= 90 ) {
		return array( 'grade' => 'A', 'score' => $score, 'label' => 'Strong', 'issues' => $issues );
	}
	if ( $score >= 75 ) {
		return array( 'grade' => 'B', 'score' => $score, 'label' => 'Good', 'issues' => $issues );
	}
	if ( $score >= 60 ) {
		return array( 'grade' => 'C', 'score' => $score, 'label' => 'Needs work', 'issues' => $issues );
	}
	if ( $score >= 45 ) {
		return array( 'grade' => 'D', 'score' => $score, 'label' => 'At risk', 'issues' => $issues );
	}
	return array( 'grade' => 'F', 'score' => $score, 'label' => 'Critical', 'issues' => $issues );
}

/**
 * Fetches live /api/lookup report only when explicitly triggered via nonced POST.
 *
 * @param string $domain Public hostname to inspect.
 * @return array<string, mixed>|WP_Error
 */
function cmh_mc_fetch_live_report( $domain ) {
	$clean_host = strtolower( preg_replace( '/[^a-z0-9.-]/i', '', (string) $domain ) );
	if ( '' === $clean_host || false === strpos( $clean_host, '.' ) ) {
		return new WP_Error( 'cmh_mc_invalid_host', __( 'Live check requires a public domain name (not localhost).', 'change-my-host-pre-migration-speed-check' ) );
	}

	$url = add_query_arg( 'site', $clean_host, 'https://changemyhost.com/api/lookup' );
	$res = wp_remote_get(
		$url,
		array(
			'timeout' => 12,
			'headers' => array( 'Accept' => 'application/json' ),
		)
	);
	if ( is_wp_error( $res ) ) {
		return $res;
	}

	$code = wp_remote_retrieve_response_code( $res );
	$body = wp_remote_retrieve_body( $res );
	if ( 200 !== $code ) {
		return new WP_Error(
			'cmh_mc_http_error',
			/* translators: %d: HTTP status code. */
			sprintf( __( 'Lookup service returned HTTP %d.', 'change-my-host-pre-migration-speed-check' ), (int) $code )
		);
	}

	$decoded = json_decode( $body, true );
	if ( ! is_array( $decoded ) || empty( $decoded['domain'] ) ) {
		return new WP_Error( 'cmh_mc_bad_json', __( 'Unexpected response from lookup service.', 'change-my-host-pre-migration-speed-check' ) );
	}

	set_transient( CMH_MC_TRANSIENT, $decoded, 6 * HOUR_IN_SECONDS );
	return $decoded;
}

/**
 * Renders the Tools -> Host & Migration Check admin page.
 */
function cmh_mc_render_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'change-my-host-pre-migration-speed-check' ) );
	}

	$diag      = cmh_mc_local_diagnostics();
	$report    = get_transient( CMH_MC_TRANSIENT );
	$error_msg = '';

	if ( isset( $_POST['cmh_mc_run_live'] ) ) {
		check_admin_referer( 'cmh_mc_live_check' );
		$target = isset( $_POST['cmh_mc_domain'] )
			? sanitize_text_field( wp_unslash( $_POST['cmh_mc_domain'] ) )
			: $diag['host'];
		$fetched = cmh_mc_fetch_live_report( $target );
		if ( is_wp_error( $fetched ) ) {
			$error_msg = $fetched->get_error_message();
		} else {
			$report = $fetched;
		}
	}

	$target_domain = is_array( $report ) && ! empty( $report['domain'] ) ? (string) $report['domain'] : (string) $diag['host'];
	$quote_url     = 'https://changemyhost.com/contact/?website=' . rawurlencode( $target_domain ) . '&from=wp-plugin';
	$compare_url   = 'https://changemyhost.com/tools/compare-sites/?a=' . rawurlencode( $target_domain );
	$audit_url     = 'https://changemyhost.com/audit/?site=' . rawurlencode( $target_domain );
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'Host & Migration Readiness Check', 'change-my-host-pre-migration-speed-check' ); ?></h1>
		<p><?php esc_html_e( 'Review local WordPress readiness locally, or run an opt-in external check for your real host, DNS, email MX/SPF/DMARC safety, security headers, and server TTFB speed.', 'change-my-host-pre-migration-speed-check' ); ?></p>

		<h2><?php esc_html_e( '1. Local WordPress Snapshot (runs 100% on this server)', 'change-my-host-pre-migration-speed-check' ); ?></h2>
		<table class="widefat striped" style="max-width:760px;">
			<tbody>
				<tr>
					<th style="width:240px;"><?php esc_html_e( 'Site domain', 'change-my-host-pre-migration-speed-check' ); ?></th>
					<td><code><?php echo esc_html( $diag['host'] ); ?></code></td>
				</tr>
				<tr>
					<th><?php esc_html_e( 'WordPress / PHP', 'change-my-host-pre-migration-speed-check' ); ?></th>
					<td>
						WordPress <?php echo esc_html( $diag['wp_version'] ); ?> · PHP <?php echo esc_html( $diag['php_version'] ); ?>
						<?php if ( $diag['php_old'] ) : ?>
							<span style="color:#b45309;font-weight:600;margin-left:8px;"><?php esc_html_e( 'Recommend PHP 8.2+ after moving', 'change-my-host-pre-migration-speed-check' ); ?></span>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th><?php esc_html_e( 'Active stack', 'change-my-host-pre-migration-speed-check' ); ?></th>
					<td>
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: theme name, 2: active plugin count. */
								__( 'Theme: %1$s · Active plugins: %2$d', 'change-my-host-pre-migration-speed-check' ),
								$diag['theme_name'],
								(int) $diag['plugin_count']
							)
						);
						?>
					</td>
				</tr>
				<tr>
					<th><?php esc_html_e( 'Database footprint', 'change-my-host-pre-migration-speed-check' ); ?></th>
					<td><?php echo null !== $diag['db_mb'] ? esc_html( $diag['db_mb'] . ' MB' ) : esc_html__( 'Unknown', 'change-my-host-pre-migration-speed-check' ); ?></td>
				</tr>
				<tr>
					<th><?php esc_html_e( 'Site HTTPS / WP-Cron', 'change-my-host-pre-migration-speed-check' ); ?></th>
					<td>
						<?php
						echo esc_html( $diag['is_https'] ? 'HTTPS enabled' : 'Plain HTTP detected' );
						echo ' · ';
						echo esc_html( $diag['wp_cron_off'] ? 'Server cron configured' : 'Default WP-Cron' );
						?>
					</td>
				</tr>
			</tbody>
		</table>

		<h2 style="margin-top:24px;"><?php esc_html_e( '2. Opt-in Live Host, Email & Security Audit', 'change-my-host-pre-migration-speed-check' ); ?></h2>
		<p class="description" style="max-width:760px;">
			<?php
			esc_html_e(
				'Clicking the button below sends only the domain name below to changemyhost.com/api/lookup to inspect public DNS, MX/SPF/DMARC, HTTPS redirects, security headers, and server TTFB. Nothing runs automatically.',
				'change-my-host-pre-migration-speed-check'
			);
			?>
		</p>
		<form method="post" action="" style="margin-top:10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
			<?php wp_nonce_field( 'cmh_mc_live_check' ); ?>
			<input
				type="text"
				name="cmh_mc_domain"
				value="<?php echo esc_attr( $target_domain ); ?>"
				class="regular-text"
				placeholder="example.com"
			/>
			<button type="submit" name="cmh_mc_run_live" value="1" class="button button-primary">
				<?php esc_html_e( 'Run Live Host, Email & Security Check', 'change-my-host-pre-migration-speed-check' ); ?>
			</button>
		</form>

		<?php if ( '' !== $error_msg ) : ?>
			<div class="notice notice-error inline" style="max-width:760px;margin-top:12px;">
				<p><?php echo esc_html( $error_msg ); ?></p>
			</div>
		<?php endif; ?>

		<?php if ( is_array( $report ) && ! empty( $report['domain'] ) ) : ?>
			<?php $grade = cmh_mc_grade_report( $report ); ?>
			<div class="card" style="max-width:760px;margin-top:16px;padding:18px 20px;">
				<h3 style="margin-top:0;">
					<?php
					echo esc_html(
						sprintf(
							/* translators: 1: domain, 2: grade letter, 3: numeric score. */
							__( '%1$s — Grade %2$s (%3$d/100)', 'change-my-host-pre-migration-speed-check' ),
							$report['domain'],
							$grade['grade'],
							$grade['score']
						)
					);
					?>
				</h3>

				<?php if ( ! empty( $grade['issues'] ) ) : ?>
					<ul style="list-style:disc;margin-left:20px;color:#991b1b;">
						<?php foreach ( $grade['issues'] as $issue ) : ?>
							<li><?php echo esc_html( $issue ); ?></li>
						<?php endforeach; ?>
					</ul>
				<?php else : ?>
					<p style="color:#065f46;font-weight:600;"><?php esc_html_e( 'Looking strong — all automated HTTPS, security header, and email auth checks passed.', 'change-my-host-pre-migration-speed-check' ); ?></p>
				<?php endif; ?>

				<table class="widefat striped" style="margin-top:12px;">
					<tbody>
						<tr>
							<th style="width:200px;"><?php esc_html_e( 'Web host / CDN', 'change-my-host-pre-migration-speed-check' ); ?></th>
							<td>
								<?php
								$host_label = $report['host']['name'] ?? ( ! empty( $report['hiddenBehind'] ) ? 'Hidden behind ' . $report['hiddenBehind'] : 'Unknown' );
								echo esc_html( (string) $host_label );
								if ( ! empty( $report['cdn']['name'] ) && $report['cdn']['name'] !== $host_label ) {
									echo esc_html( ' · CDN: ' . $report['cdn']['name'] );
								}
								?>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'DNS / Registrar', 'change-my-host-pre-migration-speed-check' ); ?></th>
							<td>
								<?php
								echo esc_html( (string) ( $report['dns']['name'] ?? '—' ) );
								if ( ! empty( $report['registrar']['name'] ) ) {
									echo esc_html( ' · Registrar: ' . $report['registrar']['name'] );
								}
								?>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'Email (MX / Auth)', 'change-my-host-pre-migration-speed-check' ); ?></th>
							<td>
								<?php
								echo esc_html( (string) ( $report['email']['name'] ?? '—' ) );
								if ( is_array( $report['emailAuth'] ?? null ) ) {
									echo esc_html(
										sprintf(
											' · SPF %s · DMARC %s',
											! empty( $report['emailAuth']['spf'] ) ? '✓' : '✗',
											! empty( $report['emailAuth']['dmarc'] ) ? '✓' : '✗'
										)
									);
								}
								?>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'TTFB & HTTPS', 'change-my-host-pre-migration-speed-check' ); ?></th>
							<td>
								<?php
								if ( is_array( $report['speed'] ?? null ) ) {
									echo esc_html( (int) ( $report['speed']['ms'] ?? 0 ) . ' ms · ' );
									echo esc_html( ! empty( $report['speed']['https'] ) ? 'HTTPS on' : 'No HTTPS' );
								} else {
									echo '—';
								}
								?>
							</td>
						</tr>
					</tbody>
				</table>

				<p style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;">
					<a href="<?php echo esc_url( $quote_url ); ?>" target="_blank" rel="noopener noreferrer" class="button button-primary">
						<?php esc_html_e( 'Get a free zero-downtime moving plan', 'change-my-host-pre-migration-speed-check' ); ?>
					</a>
					<a href="<?php echo esc_url( $compare_url ); ?>" target="_blank" rel="noopener noreferrer" class="button">
						<?php esc_html_e( 'Compare vs a competitor', 'change-my-host-pre-migration-speed-check' ); ?>
					</a>
					<a href="<?php echo esc_url( $audit_url ); ?>" target="_blank" rel="noopener noreferrer" class="button">
						<?php esc_html_e( 'Open shareable A–F audit card', 'change-my-host-pre-migration-speed-check' ); ?>
					</a>
				</p>
			</div>
		<?php endif; ?>
	</div>
	<?php
}
