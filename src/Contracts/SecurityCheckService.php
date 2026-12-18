<?php

namespace Dgtlss\OWASPAdvisor\Contracts;

use Dgtlss\OWASPAdvisor\Data\Rule;

interface SecurityCheckService
{
    /** @return iterable<Rule> */
    public function rules(): iterable;
}
