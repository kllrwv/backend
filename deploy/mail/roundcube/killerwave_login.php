<?php
class killerwave_login extends rcube_plugin
{
    private function bridge(string $action, string $token): array
    {
        $key = file_get_contents('/run/killerwave-mail/bridge-key');
        $ch = curl_init('http://api:18080/api/mail/internal/' . $action);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode(['token' => $token], JSON_THROW_ON_ERROR),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Kw-Mail-Bridge: ' . trim($key)],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 5,
        ]);
        $body = curl_exec($ch);
        return [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), is_string($body) ? json_decode($body, true) : null];
    }
    public function init()
    {
        $this->add_hook('startup', [$this, 'gate']);
    }
    public function gate(array $args): array
    {
        $rcmail = rcmail::get_instance();
        $pick = ($_GET['_kw_pick'] ?? null) === '1';
        if ($pick) {
            $state = bin2hex(random_bytes(32));
            setcookie('__Host-kw_mail_state', $state, ['expires' => time() + 1800, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
            header('Cache-Control: no-store');
            header('Location: https://killerwave.xyz/mail?state=' . $state, true, 303);
            exit;
        }
        $ticket = $_GET['_kw_ticket'] ?? null;
        if ($ticket !== null) {
            $state = $_GET['_kw_state'] ?? null;
            $expected = $_COOKIE['__Host-kw_mail_state'] ?? null;
            if (is_string($ticket) && preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $ticket)
                && is_string($state) && is_string($expected) && hash_equals($expected, $state)) {
                setcookie('__Host-kw_mail_state', '', ['expires' => 1, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
                [$status, $claim] = $this->bridge('claim', $ticket);
                if ($status === 200 && is_array($claim) && isset($claim['email'], $claim['password'], $claim['session'])) {
                    $rcmail->kill_session();
                    if ($rcmail->login($claim['email'], $claim['password'], $rcmail->autoselect_host(), false)) {
                        $rcmail->session->remove('temp');
                        $rcmail->session->regenerate_id(false);
                        $_SESSION['killerwave_mail'] = $claim['session'];
                        $rcmail->session->set_auth_cookie();
                        $rcmail->log_login();
                        header('Cache-Control: no-store');
                        header('Location: /?_task=mail', true, 303);
                        exit;
                    }
                }
            }
            header('Cache-Control: no-store');
            header('Location: /?_kw_failed=1', true, 303);
            exit;
        }
        if (!empty($_SESSION['user_id']) && is_string($_SESSION['killerwave_mail'] ?? null)) {
            [$status] = $this->bridge('validate', $_SESSION['killerwave_mail']);
            if ($status === 204) {
                return $args;
            }
        }
        if (!empty($_SESSION['user_id'])) {
            $rcmail->kill_session();
        }
        $this->landing(($_GET['_kw_failed'] ?? null) === '1');
    }
    private function landing(bool $failed): never
    {
        header('Cache-Control: no-store');
        header('Content-Type: text/html; charset=utf-8');
        header("Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'");
        $copy = json_decode(file_get_contents(__DIR__ . '/login.json'), true, 512, JSON_THROW_ON_ERROR);
        $t = static fn(string $key): string => htmlspecialchars($copy[$key], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        echo '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . $t('title') . '</title><link rel="icon" href="/brand/logo.svg"><link rel="stylesheet" href="/brand/mail.css"></head>';
        echo '<body><main><section class="card"><img src="/brand/logo.svg" alt="" width="58" height="58"><h1>' . $t('title') . '</h1><p>' . $t('intro') . '</p>';
        if ($failed) {
            echo '<p class="error" role="alert">' . $t('error') . '</p>';
        }
        echo '<a class="sign-in" href="/?_kw_pick=1">' . $t('signIn') . '<span aria-hidden="true">↗</span></a></section>';
        echo '<footer><a href="https://killerwave.xyz/">' . $t('home') . '</a><a href="https://t.me/kllrwvapp">' . $t('help') . '</a></footer></main></body></html>';
        exit;
    }
}
