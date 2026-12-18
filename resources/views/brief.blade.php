<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ $brief['application'] }} · {{ ucfirst($brief['audience']) }} assessment</title>
<style>
body{max-width:890px;margin:0 auto;color:#182738;font:15px/1.55 system-ui,sans-serif;padding:3% 5%;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
header,footer{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 0;border-bottom:2px solid #1a4067}
button{background:white;border:1px solid #bcc9d4;border-radius:4px;padding:8px 14px;color:inherit;cursor:pointer}
h1{letter-spacing:-1px;line-height:1.2;margin-bottom:8px}
h2{font-size:19px;margin:30px 0 8px;break-after:avoid}
p{margin:6px 0;max-width:80ch}
small,footer{color:#516379}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 6px;border-bottom:1px solid #dde3e9}
th{background:#f3f6fa;font-weight:600}
tr{break-inside:avoid}
footer{margin-top:36px;border-top:1px solid #bcc9d4;border-bottom:0;font-size:13px}
@media(max-width:560px){table{font-size:12px;table-layout:fixed}th,td{padding:6px 3px}}
@media print{
    @page{margin:16mm}
    button{display:none}
    body{padding:0;font-size:10pt;line-height:1.4}
    td,th{font-size:10pt;padding:5px;overflow-wrap:normal}
    th,td:last-child{white-space:nowrap}
    td:first-child{overflow-wrap:break-word}
    h2{margin:15px 0 5px}
    footer{margin-top:18px;break-inside:avoid}
    header,footer{padding:8px 0}
    h1{margin:12px 0 5px}
}
</style>
</head>
<body>
<header><b>{{ config('owaspadvisor.reporting.brand') ?: 'OWASP Advisor' }}</b><button onclick="window.print()">Print or save PDF</button></header>
<h1>{{ $brief['application'] }} security assessment</h1>
<small>{{ ucfirst($brief['audience']) }} summary · {{ (new DateTimeImmutable($brief['generated_at']))->setTimezone(new DateTimeZone('UTC'))->format('j F Y, H:i T') }} · {{ $brief['environment'] }} · {{ $brief['profile'] }}</small>
<h2>Summary</h2>
<p>{{ $brief['actions_count'] }} {{ $brief['actions_count']===1?'item needs':'items need' }} attention across local policy checks and documented reviews. The application team has verified {{ $brief['maturity']['percent'] }}% of applicable profile controls.</p>
<p>Policy score {{ $brief['score'] ?? 'unavailable' }} ({{ $brief['coverage']['evaluated'] }} of {{ $brief['coverage']['total'] }} rules scored). Advisor maturity {{ $brief['maturity']['level'] }} · {{ $brief['maturity']['label'] }}.</p>
<p>{{ $brief['counts']['error'] }} check errors, {{ $brief['counts']['unknown'] }} unknown results and {{ $brief['counts']['skipped'] }} skipped results.</p>
@if($change=$brief['comparison'])
    <p>Since the previous assessment · {{ $change['introduced'] }} new findings and {{ $change['resolved'] }} no longer observed. Score change {{ isset($change['delta']) ? sprintf('%+d',$change['delta']) : 'unavailable' }}.</p>
@endif
@if($source=$brief['external'])
    <p>Warden gate {{ $source['gate'] }}. Warden reported {{ $source['count'] }} findings on {{ (new DateTimeImmutable($source['scanned_at']))->setTimezone(new DateTimeZone('UTC'))->format('j F Y, H:i T') }}. Scope covers {{ implode(', ',$source['audits']) }}. {{ implode(', ',$source['limitations']) }}</p>
@else
    <p>No Warden assessment was supplied. Dependency and deployment checks are outside this review.</p>
@endif
<h2>OWASP Top 10 review</h2>
<table><thead><tr><th>Category</th><th>Verified</th><th>Failed</th><th>Other</th></tr></thead>
<tbody>
@foreach(\Dgtlss\OWASPAdvisor\Data\Rule::CATEGORIES as $id=>$name)
    @php($stats=$brief['top10'][$id]??null)
    @php($count=($stats['statuses']['automatic']??0)+($stats['statuses']['manual']??0))
    <tr><td>{{ $id }} {{ ucfirst(str_replace('_',' ',$name)) }}</td>
        @if($stats)<td>{{ $count }}</td><td>{{ $stats['statuses']['failed']??0 }}</td><td>{{ $stats['total']-$count-($stats['statuses']['failed']??0) }}</td>
        @else<td colspan="3">Outside profile</td>@endif
    </tr>
@endforeach
</tbody></table>
<small>Other includes pending, insufficient, expired, changed and inapplicable controls.</small>
<h2>ASVS 5.0.0 · Level {{ $brief['level'] }}</h2>
<p>{{ $brief['asvs']['total'] }} requirements in scope. @foreach($brief['asvs']['statuses'] as $status=>$total) {{ $total }} {{ $status }}{{ $loop->last?'.':',' }} @endforeach</p>
@if($brief['audience']==='client')
<h2>Follow-up actions</h2>
<table><thead><tr><th>Reference</th><th>Area</th><th>Outcome</th><th>Owner</th><th>Due</th></tr></thead><tbody>
@forelse($brief['actions'] as $item)
<tr><td>{{ $item['id'] }}</td><td>{{ $item['group'] }}<br><small>{{ $item['guidance'] }}</small>
@foreach($item['publications'] ?? [] as $notice)
<br><small><a href="{{ $notice['url'] }}">{{ \Dgtlss\OWASPAdvisor\Assessment\Provenance::label($notice) }}</a> · {{ substr($notice['updated_at'], 0, 10) }}</small>
@endforeach
</td><td>{{ $item['status'] }}</td><td>{{ $item['owner'] }}</td><td>{{ $item['due']??'—' }}</td></tr>
@empty<tr><td colspan="5">No recorded exceptions requiring follow-up.</td></tr>@endforelse
</tbody></table>
@if($brief['resolved'])<p>Previously observed rule IDs · {{ implode(', ',$brief['resolved']) }}</p>@endif
<h2>Control register</h2>
<table><thead><tr><th>Assessment question</th><th>Evidence status</th><th>Expires</th></tr></thead><tbody>
@foreach($brief['controls'] as $key=>$row)
<tr><td>{{ $key }} · {{ $row['question'] }}</td><td>{{ $row['status'] }}</td><td>{{ $row['expires']??'—' }}</td></tr>
@endforeach
</tbody></table>
@endif
<footer><p>This assessment reflects the supplied evidence at the time of review. It cannot establish regulatory compliance or certify application security.</p>
@isset($brief['signoff'])<p>Reviewed by {{ $brief['signoff']['reviewer'] }} · {{ $brief['signoff']['time'] }}</p>@else<p>Awaiting reviewer sign-off</p>@endisset</footer>
</body></html>
