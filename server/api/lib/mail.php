<?php
// Branded CloudUp emails: one card layout (logo, heading, intro, a
// highlighted code or key, notes, footer) sent as HTML with a plain-text
// alternative. Table layout and inline styles, because mail apps ignore
// stylesheets and most of modern CSS.

declare(strict_types=1);

const MAIL_FROM = 'CloudUp <noreply@demelos.com>';
const MAIL_SENDER = 'noreply@demelos.com';
const MAIL_LOGO = 'https://www.demelos.com/tools/cloudup/mark.png';
const MAIL_SITE = 'https://www.demelos.com/tools/cloudup/';
const MAIL_PRIVACY = 'https://www.demelos.com/tools/cloudup/privacy.html';
const MAIL_TAGLINE = 'Your cloud storage, right in Finder.';

/** HTML-escape. */
function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/**
 * Build an email from its parts:
 *   title     heading
 *   intro     sentence above the highlighted value (plain text)
 *   link      optional [label, url] appended to the intro
 *   code      optional value shown large in a box (a code or a key)
 *   wide      true for a long value (a license key): smaller, wraps
 *   notes     paragraphs below the box
 *   button    optional [label, url] shown as a button after the notes
 * Returns [plain text, html].
 */
function render_email(array $e): array
{
    $title = $e['title'];
    $intro = $e['intro'] ?? '';
    $link = $e['link'] ?? null;
    $code = $e['code'] ?? null;
    $notes = $e['notes'] ?? [];
    $button = $e['button'] ?? null;

    // Plain text.
    $text = $title . "\n\n" . $intro . ($link ? ' ' . $link[0] . ' (' . $link[1] . ')' : '') . ($e['intro_end'] ?? '') . "\n";
    if ($code !== null) {
        $text .= "\n    " . $code . "\n";
    }
    foreach ($notes as $n) {
        $text .= "\n" . $n . "\n";
    }
    if ($button) {
        $text .= "\n" . $button[0] . ': ' . $button[1] . "\n";
    }
    $text .= "\n--\n" . MAIL_TAGLINE . "\n(c) " . date('Y') . ' demelos LLC  ' . MAIL_SITE . "\n";

    // HTML.
    $font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
    $introEnd = $e['intro_end'] ?? '';
    $introHtml = h($intro);
    if ($link) {
        $introHtml .= ' <a href="' . h($link[1]) . '" style="color:#0a64f0;text-decoration:underline;">' . h($link[0]) . '</a>';
    }
    $introHtml .= h($introEnd);
    $box = '';
    if ($code !== null) {
        $wide = !empty($e['wide']);
        $size = $wide ? '17px' : '34px';
        $spacing = $wide ? '1px' : '10px';
        $box = '<tr><td style="padding:20px 32px 0 32px;">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            . 'style="background:#e8eef7;border:1px solid #c9d6e8;border-radius:10px;">'
            . '<tr><td align="center" style="padding:22px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;'
            . "font-size:$size;font-weight:700;letter-spacing:$spacing;color:#13223d;word-break:break-all;\">"
            . h($code) . '</td></tr></table></td></tr>';
    }
    $notesHtml = '';
    foreach ($notes as $i => $n) {
        $top = $i === 0 ? '14px' : '10px';
        // The short expiry line under a code is centred like the code; longer
        // notes (and everything in the license-key email) read better left.
        $align = ($i === 0 && $code !== null && empty($e['wide'])) ? 'center' : 'left';
        $notesHtml .= "<tr><td align=\"$align\" style=\"padding:$top 32px 0 32px;font-family:$font;"
            . 'font-size:13px;line-height:1.55;color:#5f6b7d;">' . h($n) . '</td></tr>';
    }
    $buttonHtml = '';
    if ($button) {
        $buttonHtml = '<tr><td style="padding:20px 32px 0 32px;"><table role="presentation" cellpadding="0" cellspacing="0" border="0">'
            . '<tr><td style="background:#0a64f0;border-radius:8px;">'
            . '<a href="' . h($button[1]) . '" style="display:inline-block;padding:11px 20px;font-family:' . $font
            . ';font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;">' . h($button[0]) . '</a>'
            . '</td></tr></table></td></tr>';
    }
    $year = date('Y');
    $logo = h(MAIL_LOGO);
    $site = h(MAIL_SITE);
    $privacy = h(MAIL_PRIVACY);
    $tagline = h(MAIL_TAGLINE);
    $titleHtml = h($title);
    $preheader = h($code !== null && empty($e['wide']) ? "$title: $code" : $title);

    $html = <<<HTML
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>{$titleHtml}</title></head>
<body style="margin:0;padding:0;background:#f2f4f8;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{$preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f2f4f8;">
<tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
 style="max-width:560px;background:#ffffff;border-radius:14px;border:1px solid #e3e7ee;">
<tr><td style="padding:28px 32px 0 32px;">
 <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
  <td style="vertical-align:middle;"><img src="{$logo}" width="40" height="28" alt="" style="display:block;border:0;"></td>
  <td style="vertical-align:middle;padding-left:10px;font-family:{$font};font-size:19px;font-weight:700;color:#13223d;">CloudUp</td>
 </tr></table>
</td></tr>
<tr><td style="padding:24px 32px 0 32px;font-family:{$font};font-size:22px;line-height:1.3;font-weight:700;color:#13223d;">{$titleHtml}</td></tr>
<tr><td style="padding:12px 32px 0 32px;font-family:{$font};font-size:15px;line-height:1.55;color:#2b3445;">{$introHtml}</td></tr>
{$box}
{$notesHtml}
{$buttonHtml}
<tr><td style="padding:26px 32px 0 32px;"><div style="border-top:1px solid #e3e7ee;line-height:1px;font-size:1px;">&nbsp;</div></td></tr>
<tr><td style="padding:16px 32px 28px 32px;font-family:{$font};font-size:12px;line-height:1.6;color:#6b7686;">
 {$tagline}<br>
 &copy; {$year} demelos LLC &middot; <a href="{$site}" style="color:#6b7686;text-decoration:underline;">www.demelos.com/tools/cloudup</a>
 &middot; <a href="{$privacy}" style="color:#6b7686;text-decoration:underline;">Privacy</a>
</td></tr>
</table>
</td></tr>
</table>
</body></html>
HTML;
    return [$text, $html];
}

/** Queue an email; sent after the response is flushed, so the reply time
 *  doesn't show whether an email went out. */
function queue_mail(string $to, string $subject, array $email): void
{
    $GLOBALS['cloudup_mail'][] = [$to, $subject, $email];
}

/** The MIME message for one email: headers and body (multipart/alternative). */
function build_mail(string $subject, array $email): array
{
    [$text, $html] = render_email($email);
    $boundary = 'cloudup-' . bin2hex(random_bytes(12));
    $headers = implode("\r\n", [
        'From: ' . MAIL_FROM,
        'MIME-Version: 1.0',
        "Content-Type: multipart/alternative; boundary=\"$boundary\"",
        'Auto-Submitted: auto-generated',
    ]);
    $body = "--$boundary\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode($text))
        . "--$boundary\r\n"
        . "Content-Type: text/html; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode($html))
        . "--$boundary--\r\n";
    return [$headers, $body];
}

function send_queued_mail(): void
{
    foreach ($GLOBALS['cloudup_mail'] ?? [] as [$to, $subject, $email]) {
        if (is_test_email($to)) {
            continue; // test accounts never get mail
        }
        [$headers, $body] = build_mail($subject, $email);
        if (!@mail($to, $subject, $body, $headers, '-f ' . MAIL_SENDER)) {
            log_error('mail() failed');
        }
    }
    $GLOBALS['cloudup_mail'] = [];
}

// ---------------------------------------------------------------- the emails

function mail_verify_code(string $to, string $code): void
{
    queue_mail($to, 'Your CloudUp verification code', [
        'title' => 'Your verification code',
        'intro' => 'Enter this code in CloudUp to finish creating your account:',
        'code' => $code,
        'notes' => ["This code expires in 30 minutes. If you didn't create a CloudUp account, you can ignore this email."],
    ]);
}

function mail_reset_code(string $to, string $code): void
{
    queue_mail($to, 'Your CloudUp password reset code', [
        'title' => 'Reset your password',
        'intro' => 'Enter this code in CloudUp to choose a new password:',
        'code' => $code,
        'notes' => [
            "This code expires in 30 minutes. If you didn't ask for it, ignore this email and your password stays the same.",
            'Resetting without your recovery key erases the connections synced to your account. The copies on your Macs stay.',
        ],
    ]);
}

function mail_register_attempt(string $to): void
{
    queue_mail($to, 'CloudUp sign-up attempt', [
        'title' => 'Someone tried to sign up with your email',
        'intro' => 'A CloudUp account already exists for this address, so nothing was created.',
        'notes' => [
            'If it was you, sign in instead. Forgot your password? Use "Forgot password" on the sign-in screen.',
            "If it wasn't you, ignore this email. Nothing has changed.",
        ],
    ]);
}

function mail_license_code(string $to, string $code): void
{
    queue_mail($to, 'Your CloudUp code', [
        'title' => 'Your CloudUp code',
        'intro' => 'Enter this code in CloudUp, or on the',
        'link' => ['CloudUp page', CLOUDUP_PAGE],
        'intro_end' => ', to get your free license:',
        'code' => $code,
        'notes' => ["This code expires in 30 minutes. If you didn't ask for it, you can ignore this email."],
    ]);
}

function mail_license_key(string $to, string $key): void
{
    queue_mail($to, 'Your CloudUp license', [
        'title' => 'Your CloudUp license',
        'intro' => 'Thanks for using CloudUp. Here is your free license key:',
        'code' => $key,
        'wide' => true,
        'notes' => [
            'It works on up to ' . LICENSE_MAX_ACTIVATIONS . ' Macs. CloudUp asks for it the first time it opens: paste the key, or enter this email address and the code we send you.',
            "Keep this email. If you lose the key, verify your email again on the CloudUp page and we'll send the same key.",
        ],
        'button' => ['Download CloudUp', CLOUDUP_PAGE],
    ]);
}
