<article>
    <b>{{ $id }} · {{ $row['group'] }} · {{ $row['status'] }}</b>
    <p>{{ $row['question'] }}</p>
    <small>Tests · {{ $row['test'] }}</small>
    @foreach($row['mapped_tests'] as $test)
        <small>{{ $test }} · {{ $row['outcomes'][$test] ?? 'no recorded result' }}</small>
    @endforeach
    @if($record=$row['review'])
        <small>Owner {{ $record['owner'] }} · Reviewed {{ $record['reviewed'] }} · Expires {{ $record['expires'] }}
            @if($record['due']) · Due {{ $record['due'] }} @endif
        </small>
        <p>{{ $record['evidence'] }}</p>
    @endif
</article>
