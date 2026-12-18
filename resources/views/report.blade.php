<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ $report['application'] }} · Security assessment</title>
<style>
:root {
    color-scheme: light;
    --paper:#fff; --ink:#172536; --sub:#526274; --muted:#edeeee; --line:#d7dde4;
    --wash:#f5f7f9; --blue:#174c9b; --mark:#173969; --green:#187055;
    --red:#b12536; --amber:#965000; --hover:#f0f5fc;
}
:root.dark {
    color-scheme: dark;
    --paper:#161c24; --ink:#e5ebf2; --sub:#abb9ca; --muted:#2a3340; --line:#394554;
    --wash:#1f2732; --blue:#8cbcff; --mark:#96bef5; --green:#6ddbb2;
    --red:#ff95a0; --amber:#ffc16a; --hover:#223349;
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
main,header,footer{max-width:1192px;padding-inline:44px;margin:auto}
header,nav,.identity,.tools,.metric,.heading,footer,.tools label{display:flex;align-items:center}
header,footer,.heading{justify-content:space-between;gap:16px}
header{min-height:76px}
.identity{font-size:16px;font-weight:650;letter-spacing:-.35px;gap:10px}
.identity svg{color:var(--mark);flex:none}
nav,.tools{gap:10px}
button,input,select{font:inherit;color:inherit;background:var(--paper);border:1px solid var(--line);border-radius:5px;padding:7px 12px;line-height:20px;height:36px}
button,summary,select{cursor:pointer}
button{display:inline-flex;align-items:center;gap:8px;font-weight:500}
button:hover,select:hover{border-color:var(--sub)}
button svg,.tools svg{width:16px;height:16px;stroke:currentColor;stroke-width:1.6;fill:none;stroke-linejoin:round;stroke-linecap:round}
#theme{padding:8px 9px;border-color:transparent}
#theme:hover{background:var(--wash)}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.heading{padding:32px 0 26px;border-top:2px solid var(--mark);align-items:end}
h1,h2,p,dl,dd{margin:0}
h1{font-size:32px;line-height:1.2;letter-spacing:-1.15px;font-weight:650}
h2{font-size:20px;font-weight:630;letter-spacing:-.45px}
.heading p{margin-top:8px;font-size:15px}
.heading aside{text-align:right;font-size:13px;flex-shrink:0}
small,.heading aside,.label,footer,dt,.tools svg,.secondary{color:var(--sub)}
small,.label,footer{font-size:13px}
.overview{display:grid;grid-template-columns:1.15fr 1.15fr 1fr 1fr 1fr;border-block:1px solid var(--line);padding:20px 0}
.overview>div{padding-inline:26px;border-left:1px solid var(--line)}
.overview>div:first-child{padding-left:0;border:0}
.metric{font-size:27px;letter-spacing:-.7px;gap:6px;font-weight:600;line-height:1.3;margin-top:5px}
.metric span{font-size:15px;font-weight:400;letter-spacing:0;color:var(--sub);align-self:baseline}
.label{font-weight:500}
.pass{color:var(--green)}.fail,.error{color:var(--red)}.warning{color:var(--amber)}
summary{list-style:none}
summary::-webkit-details-marker{display:none}
.categories{border-bottom:1px solid var(--line)}
.categories>summary{display:flex;align-items:center;gap:9px;padding:14px 0;color:var(--blue);font-weight:550}
.categories small{margin-left:auto;font-weight:400}
summary:before{content:"";display:block;width:6px;height:6px;transform:rotate(-45deg);border:solid currentColor;border-width:0 1.5px 1.5px 0;margin:0 5px 0 2px}
details[open]>summary:before{transform:rotate(45deg) translate(-2px,-1px)}
.index{margin-top:14px;display:grid;grid-template-columns:1fr 1fr;column-gap:48px;padding:0 0 18px}
.index button{border:0;border-radius:0;border-top:1px solid var(--muted);gap:16px;font-weight:400;height:auto;text-align:left}
.index b{margin-left:auto;font-weight:600}
.index span{color:var(--sub)}
.results{margin-top:34px}
.tools{margin:16px 0;flex-wrap:wrap;font-size:13px}
.tools label{position:relative;flex:1;max-width:360px;min-width:min(210px,100%)}
.tools svg{position:absolute;left:12px}
input{width:100%;padding-left:36px}
select{padding-right:6px}
#visible{margin-left:auto;color:var(--sub)}
#reset{color:var(--blue);border:0;padding:4px}
#reset:hover{text-decoration:underline}
.grid{display:grid;grid-template-columns:20px 114px 100px minmax(220px,1fr) 112px 108px;gap:10px;padding:14px 12px;align-items:center}
.columns{background:var(--wash);border-block:1px solid var(--line);padding-block:9px;font-size:12px;color:var(--sub);font-weight:600}
.entry{border-bottom:1px solid var(--muted);break-inside:avoid}
.entry summary:hover,.entry[open] summary,.index button:hover{background:var(--hover)}
.entry summary:before{color:var(--sub)}
.title{font-weight:550}
.title small{display:block;font-weight:400;margin-top:2px}
.state{display:flex;align-items:center;gap:7px;font-weight:500;font-size:13px}
.state:before{content:"";height:7px;width:7px;border-radius:50%;background:currentColor;flex:none}
.skipped,.unknown{color:var(--sub)}
.skipped:before,.unknown:before{background:transparent;border:1px solid currentColor}
code{font:12.5px/1.6 ui-monospace,Menlo,Consolas,monospace}
dl{display:grid;grid-template-columns:120px 1fr;gap:10px 20px;margin:20px 42px 24px;max-width:860px}
a{color:var(--blue);text-underline-offset:3px}
a+a{margin-left:20px}
.notes{margin-top:18px}
footer{margin-top:48px;padding-block:19px 36px;border-top:1px solid var(--line);align-items:start}
footer p{max-width:72ch}
[hidden]{display:none!important}
@media(max-width:860px){
 main,header,footer{padding-inline:22px}
 .overview>div{padding-inline:14px}
 .grid{grid-template-columns:14px 92px 80px 1fr 78px}
 .category{display:none}
 .heading{align-items:start;flex-direction:column}
 .heading aside{text-align:left}
}
.mobile-counts{display:none}
@media(max-width:650px){
 .mobile-counts{display:block}
 header{min-height:64px}.identity{font-size:14px}nav{gap:3px}
 .print-label,.categories small,.columns{display:none}
 h1{font-size:26px}.heading{padding:20px 0;gap:8px}
 .overview{grid-template-columns:repeat(6,1fr);gap:18px 0}
 .overview>div{grid-column:span 2;padding:0 10px}
 .overview>div:nth-child(-n+2){grid-column:span 3}
 .overview>div:nth-child(3){border:0;padding:0}
 .metric{font-size:23px}.label{font-size:12px}
 .tools label{min-width:100%;max-width:none}
 .tools select{flex:1;min-width:0;max-width:48%}
 .index{grid-template-columns:1fr}
 .grid{grid-template-columns:14px 1fr 1fr auto;font-size:13px;padding-inline:0;gap:6px}
 .title{grid-area:2/2/3/-1;font-size:15px}
 dl{grid-template-columns:1fr;gap:3px;margin:12px 0 18px 20px}dt{margin-top:8px}
 footer{flex-direction:column}
}
@media print{
 @page{margin:16mm}
 main,header,footer{padding:0;max-width:none}
 body{font-size:10pt}nav,.tools{display:none}
 header{min-height:40px}.heading{flex-direction:row;padding:14px 0}
 .heading aside{text-align:right}.overview>div{padding-inline:10px}
 .grid{grid-template-columns:10px 80px 72px 1fr 70px 85px;gap:4px;padding:8px 0}
 .category,.columns{display:grid}
 .title small{display:none}
 h1{font-size:23px}
 .heading aside{font-size:12px}
 dl{margin:10px 18px;grid-template-columns:82px 1fr;gap:4px 10px}
 .state:before{print-color-adjust:exact}
 footer{margin-top:10px;padding:6px 0;break-inside:avoid}
 footer span{white-space:nowrap}
 .entry dl{margin-block:8px}
}
.ledger{border-bottom:1px solid var(--line);padding:12px 0}
.ledger summary{display:flex;align-items:center;gap:9px;font-weight:550;color:var(--blue)}
.ledger h3{font-size:15px;margin:18px 0 5px}
.ledger p{margin:6px 0;max-width:90ch}
.ledger article{border-top:1px solid var(--muted);padding:10px 0;break-inside:avoid}
.ledger article small{display:block}
</style>
</head>
<body>
<header>
    <div class="identity">
        <svg aria-hidden="true" width="27" height="27" viewBox="0 0 28 28" fill="currentColor">
            <path d="M1 2h26v5H1zM1 11h18v5H1zM1 20h10v5H1z"/>
            <path d="m15 21 4 4 8-10" fill="none" stroke="currentColor" stroke-width="3"/>
        </svg>
        {{ config('owaspadvisor.reporting.brand') ?: 'OWASP Advisor' }}
    </div>
    <nav aria-label="Report options">
        <button id="theme" aria-label="Toggle dark mode" title="Toggle dark mode"><svg viewBox="0 0 20 20"><path d="M17.5 11A7.6 7.6 0 0 1 9 2.5 7.6 7.6 0 1 0 17.5 11Z"/></svg></button>
        <button onclick="window.print()" aria-label="Print or save PDF"><svg viewBox="0 0 20 20"><path d="M5 7V2h10v5M5 14H2V7h16v7h-3M5 11h10v7H5zM15 9h.1"/></svg><span class="print-label">Print or save PDF</span></button>
    </nav>
</header>
<main>
    <div class="heading">
        <div>
            <h1>Security assessment</h1>
            <p>{{ $report['application'] }} <span class="secondary"> / {{ ucfirst($report['environment']) }}</span></p>
        </div>
        <aside>{{ (new DateTimeImmutable($report['generated_at']))->setTimezone(new DateTimeZone('UTC'))->format('j F Y, H:i T') }}<br>Laravel {{ $report['laravel'] }} &nbsp; / &nbsp; PHP {{ $report['php'] }} &nbsp; / &nbsp; {{ ['saas'=>'SaaS','api'=>'API'][$report['profile']] ?? ucfirst($report['profile']) }} profile</aside>
    </div>
    <div class="overview">
        <div><div class="label">Policy score</div><div class="metric">{{ $report['score'] ?? '—' }}<span>/ 100</span></div></div>
        <div><div class="label">Rules scored</div><div class="metric">{{ $report['coverage']['evaluated'] }}<span>of {{ $report['coverage']['total'] }}</span></div></div>
        <div><div class="label">Failures</div><div class="metric {{ $report['counts']['fail']?'fail':'' }}">{{ $report['counts']['fail'] }}</div></div>
        <div><div class="label">Warnings</div><div class="metric {{ $report['counts']['warning']?'warning':'' }}">{{ $report['counts']['warning'] }}</div></div>
        <div><div class="label">Check errors</div><div class="metric {{ $report['counts']['error']?'error':'' }}">{{ $report['counts']['error'] }}</div></div>
    </div>
    <details class="categories">
        <summary>Assessment breakdown <small>Grade {{ $report['grade'] }} &nbsp; / &nbsp; {{ $report['counts']['pass'] }} passed &nbsp; / &nbsp; {{ $report['counts']['unknown'] }} unknown &nbsp; / &nbsp; {{ $report['counts']['skipped'] }} skipped</small></summary>
        <p class="mobile-counts">Grade {{ $report['grade'] }}. {{ $report['counts']['pass'] }} passed, {{ $report['counts']['unknown'] }} unknown and {{ $report['counts']['skipped'] }} skipped.</p>
        <p>Findings by severity &nbsp; @foreach($report['severity'] as $level=>$total){{ $total }} {{ $level }}{{ $loop->last ? '' : ' / ' }}@endforeach</p>
        <div class="index">
            @foreach($report['categories'] as $id=>$score)
                <button data-id="{{ $id }}"><span>{{ $id }}</span>{{ ucfirst(str_replace('_',' ',\Dgtlss\OWASPAdvisor\Data\Rule::CATEGORIES[$id])) }}<b>{{ $score===null?'—':$score.'%' }}</b></button>
            @endforeach
        </div>
    </details>
    @if(isset($report['comparison']))
        <p class="notes">Since the previous assessment &nbsp; {{ isset($report['comparison']['delta']) ? sprintf('%+d points',$report['comparison']['delta']) : 'No comparable score' }} &nbsp; / &nbsp; {{ count($report['comparison']['introduced']) }} introduced &nbsp; / &nbsp; {{ count($report['comparison']['resolved']) }} no longer observed</p>
    @endif
    @foreach($report['expired'] as $exception)<p class="notes warning">Expired exception for {{ $exception['rule'] }}</p>@endforeach
    @isset($report['assessment'])
        @include('owaspadvisor::evidence',['assessment'=>$report['assessment']])
    @endisset
    @isset($report['signoff'])<p class="notes">Reviewed by {{ $report['signoff']['reviewer'] }} on {{ $report['signoff']['time'] }}</p>@endisset
    <h2 class="results">Advisor policy checks</h2>
    <div class="tools">
        <label><svg viewBox="0 0 20 20"><circle cx="8" cy="8" r="6"/><path d="m13 13 5 5"/></svg><input type="search" id="query" placeholder="Search rules, paths or categories" aria-label="Search results"></label>
        <select id="status" aria-label="Status"><option value="">All statuses</option>@foreach($report['counts'] as $s=>$total)<option value="{{ $s }}">{{ ucfirst($s) }} ({{ $total }})</option>@endforeach</select>
        <select id="severity" aria-label="Severity"><option value="">All severities</option>@foreach($report['severity'] as $s=>$total)<option value="{{ $s }}">{{ ucfirst($s) }}</option>@endforeach</select>
        <button id="reset" hidden>Clear filters</button>
        <span id="visible" aria-live="polite"></span>
    </div>
    <div class="columns grid" aria-hidden="true"><span></span><span>Status</span><span>Rule ID</span><span>Check</span><span>Severity</span><span class="category">OWASP 2025</span></div>
    @foreach(collect($report['findings'])->sortBy(fn($row)=>array_search($row['status'],['error','fail','warning','unknown','pass','skipped'])*10+array_search($row['severity'],['critical','high','medium','low'])) as $row)
        <details class="entry" data-status="{{ $row['status'] }}" data-severity="{{ $row['severity'] }}" data-category="{{ $row['category'] }}">
            <summary class="grid">
                <span class="state {{ $row['status'] }}">{{ ucfirst($row['status']) }}</span>
                <code>{{ $row['id'] }}</code>
                <span class="title">{{ $row['title'] }}{{ $row['suppressed']?' (suppressed)':($row['new'] && !empty($report['baseline_loaded'])?' (new)':'') }}
                    @if(in_array($row['status'],['fail','warning','error']))<small>{{ $row['message'] }}</small>@endif
                </span>
                <span>{{ ucfirst($row['severity']) }}</span><span class="category secondary">{{ $row['category'] }}</span>
            </summary>
            <dl>
                <dt>Evidence</dt><dd>{{ $row['message'] }}</dd>
                @if($row['path'])<dt>Location</dt><dd><code>{{ $row['path'] }}{{ $row['line'] ? ':'.$row['line'] : '' }}</code></dd>@endif
                <dt>Confidence</dt><dd>{{ ucfirst($row['confidence']) }}</dd>
                @if($row['suppressed'])<dt>Exception</dt><dd>{{ $row['suppressed']['reason'] }} until {{ $row['suppressed']['expires'] }}</dd>@endif
                <dt>Risk</dt><dd>{{ $row['risk'] }}</dd>
                <dt>Guidance</dt><dd>{{ $row['fix'] }}</dd>
                <dt>References</dt><dd><a href="{{ $row['references'][0] }}">OWASP Top 10</a><a href="{{ $row['references'][1] }}">Laravel documentation</a></dd>
            </dl>
        </details>
    @endforeach
    <p id="empty" class="notes" hidden>No results match this selection.</p>
</main>
<footer><p>The score covers evaluated rules only. Review warnings and unknowns with the application owner before drawing conclusions about security.</p><span>OWASP Advisor</span></footer>
<script>
const find=id=>document.getElementById(id), rows=Array.from(document.querySelectorAll('.entry')), fields=['query','severity','status'].map(find);
function filter(){
    const [term,level,state]=fields.map(field=>field.value.trim().toLowerCase());
    let count=0;
    for(const row of rows){
        const matches=/^a\d\d$/.test(term)?row.dataset.category.toLowerCase()===term:row.textContent.toLowerCase().includes(term);
        row.hidden=!matches||!!(level&&level!==row.dataset.severity)||!!(state&&state!==row.dataset.status);
        if(!row.hidden)count++;
    }
    find('visible').textContent=count+' of '+rows.length+' results';
    find('reset').hidden=fields.every(field=>!field.value);
    find('empty').hidden=count>0;
}
fields.forEach(field=>field.oninput=filter);
find('reset').onclick=()=>{fields.forEach(field=>field.value='');filter();fields[0].focus()};
document.querySelectorAll('[data-id]').forEach(button=>button.onclick=()=>{
    find('reset').click();fields[0].value=button.dataset.id;filter();button.closest('details').open=false;
});
const theme=document.documentElement.classList;
find('theme').onclick=()=>find('theme').setAttribute('aria-pressed',theme.toggle('dark'));
let closed=[],dark;
window.onbeforeprint=()=>{
    closed=Array.from(document.querySelectorAll('details:not([open])'));
    closed.forEach(row=>row.open=true);dark=theme.contains('dark');theme.remove('dark');
};
window.onafterprint=()=>{closed.forEach(row=>row.open=false);theme.toggle('dark',dark)};
filter();
</script>
</body>
</html>
