<?php

// Testbench may not discover the root package in a clean CI installation.
view()->addNamespace('owaspadvisor', dirname(__DIR__).'/resources/views');
