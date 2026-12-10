<?php
header('Content-Type: application/json');
$pid = getmypid();
$mem_peak = memory_get_peak_usage(true);
$mem_limit = ini_get('memory_limit');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $raw = file_get_contents('php://input');
    $decoded = json_decode($raw, true);
    $buffer = str_repeat("A", min(strlen($raw) * 2, 1024 * 1024));
    echo json_encode([
        'status' => 'ok',
        'worker_pid' => $pid,
        'peak_mem_bytes' => $mem_peak,
        'mem_limit' => $mem_limit,
        'items' => is_array($decoded) ? count($decoded) : 0
    ]);
} else {
    echo json_encode([
        'status' => 'healthy',
        'worker_pid' => $pid,
        'peak_mem_bytes' => $mem_peak,
        'mem_limit' => $mem_limit
    ]);
}
