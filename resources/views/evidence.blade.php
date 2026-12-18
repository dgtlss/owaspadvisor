<details class="ledger">
    <summary>Application reviews · Maturity {{ $assessment['maturity']['level'] }} / {{ $assessment['maturity']['label'] }} · {{ $assessment['maturity']['percent'] }}% verified</summary>
    <p>Advisor maturity reflects current profile reviews. The policy score above covers only local checks. Guidance {{ $assessment['version'] }}.</p>
    @foreach($assessment['controls'] as $id=>$row)
        @include('owaspadvisor::record')
    @endforeach
</details>
<details class="ledger">
    <summary>ASVS 5.0.0 · Level {{ $assessment['level'] }} · {{ $assessment['asvs_summary']['total'] }} requirements</summary>
    <p>Verification evidence for the selected level. No certification is implied.</p>
    <p>@foreach($assessment['asvs_summary']['statuses'] as $state=>$total){{ $total }} {{ $state }} &nbsp; @endforeach</p>
    <small><a href="https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release">OWASP ASVS contributors</a> · <a href="https://creativecommons.org/licenses/by-sa/4.0/">CC BY-SA 4.0</a></small>
    @foreach($assessment['asvs'] as $id=>$row)
        @include('owaspadvisor::record')
    @endforeach
</details>
<details class="ledger">
    <summary>Regression test evidence · {{ $assessment['test_run']['imported'] ?? 'No test run imported' }}</summary>
    @foreach($assessment['coverage'] as $group=>$data)
        <p>{{ $group }} &nbsp; {{ $data['tests']['passed'] ?? 0 }} / {{ $data['total'] }} with current passing tests</p>
    @endforeach
</details>
<details class="ledger">
    <summary>Advisory follow-up · {{ count($assessment['advisories']) }} guides</summary>
    <p>Inclusion alone does not establish exposure. Browse @isset($assessment['catalogue_total'])all {{ $assessment['catalogue_total'] }}@endisset guides with <code>php artisan owasp:advisories</code>.</p>
    @isset($assessment['catalogue_synced_at'])
        <p>Catalogue snapshot · {{ substr($assessment['catalogue_synced_at'], 0, 10) }} UTC</p>
    @endisset
    @foreach($assessment['advisories'] as $key=>$guide)
        <h3><a href="{{ $guide['source'] }}">{{ $key }}</a> · {{ $guide['title'] }} · {{ $guide['status'] }}{{ $guide['linked']?' · Reported by Warden':'' }}</h3>
        @foreach($guide['publications'] ?? [] as $notice)
            <p><a href="{{ $notice['url'] }}">{{ \Dgtlss\OWASPAdvisor\Assessment\Provenance::label($notice) }}</a> · {{ implode(', ', $notice['packages']) }} · Published {{ substr($notice['published_at'], 0, 10) }} · Updated {{ substr($notice['updated_at'], 0, 10) }}</p>
        @endforeach
        @isset($guide['verification'])
            <p>OWASP Advisor checklist · Related ASVS 5.0.0 section {{ $guide['verification']['section'] }} · <a href="{{ $guide['verification']['cheat_sheet'] }}">OWASP Cheat Sheet</a></p>
        @else
            <p>{{ $guide['package'] }} · Legacy guidance without verified provenance</p>
        @endisset
        <p>{{ $guide['guidance'] }}</p>
        @foreach($guide['steps'] as $id=>$row)
            @include('owaspadvisor::record')
        @endforeach
    @endforeach
</details>
@if($warden=$assessment['warden'])
    <details class="ledger" open>
        <summary>Warden · Gate {{ $warden['gate'] ?? 'not supplied' }} · {{ count($warden['findings']) }} distinct findings</summary>
        <p>{{ (new DateTimeImmutable($warden['scanned_at']))->setTimezone(new DateTimeZone('UTC'))->format('j F Y, H:i T') }} · {{ $warden['profile'] }} / {{ $warden['scope'] }} · {{ $warden['ignored'] }} ignored</p>
        @if($warden['limitations'])<p class="warning">Limited evidence · {{ implode(', ',$warden['limitations']) }}</p>@endif
        @foreach($warden['coverage'] as $name=>$coverage)
            <p>{{ $name }} · {{ $coverage['status'] }} @isset($coverage['scanned']) · {{ $coverage['scanned'] }} scanned, {{ $coverage['skipped'] }} skipped, {{ $coverage['errors'] }} errors @endisset</p>
        @endforeach
        @foreach($warden['findings'] as $item)
            <article><b>{{ $item['category'] }} · {{ $item['id'] }} · {{ $item['severity'] }}</b>
                <p>{{ $item['title'] }} {{ $item['package'] }}</p><p>{{ $item['guidance'] }}</p>
                <small>{{ $item['fingerprint'] }}</small>
            </article>
        @endforeach
    </details>
@endif
