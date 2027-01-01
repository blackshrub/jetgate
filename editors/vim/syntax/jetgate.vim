" Vim syntax file
" Language: jetgate configuration
" Homepage: https://github.com/blackshrub/jetgate

if exists("b:current_syntax")
  finish
endif

let s:cpo_save = &cpo
set cpo&vim

syn case match
" With these signs in a word, "app" in "app.example.com" is not taken for a directive.
syn iskeyword @,48-57,_,-,.,:,/,42,@-@
syn sync fromstart

" The rest of a line, up to its end or to the block that it opens.
syn region jetgateLine contained start=/[^[:blank:];}]\@=/ end=/;\%(\s\|$\)/me=s-1 end=/}\%([[:blank:];]\|$\)/me=s-1 end=/{\%([[:blank:];}]\|$\)/me=s-1 end=/$/ contains=@jetgateWords
syn region jetgateCondition contained start=/[^[:blank:];}]\@=/ end=/;\%(\s\|$\)/me=s-1 end=/}\%([[:blank:];]\|$\)/me=s-1 end=/{\%([[:blank:];}]\|$\)/me=s-1 end=/$/ contains=@jetgateWords,jetgateTest,jetgateControl

" Names of sites, paths and patterns in front of a block or a directive.
syn match jetgateSiteName /[^[:blank:]{},;"'#][^[:blank:]{},;]*/
syn match jetgateBlockPath /\S\@1<![\/@]\%({[^[:blank:]{}]*}\|[^[:blank:]{}]\|[{}]\S\@=\)\{-}\ze[,;}]\?\S\@!/ contains=jetgateOwnValue,jetgateValue
syn match jetgateEnding contained /\S\@1<!\*\%({[^[:blank:]{}]*}\|[^[:blank:]{}]\|[{}]\S\@=\)\{-}\ze[,;}]\?\S\@!/
syn match jetgateSeparator /[,;]\S\@!/

" Directives: for the whole server, for a site, for requests, and conditions.
syn keyword jetgateServer nextgroup=jetgateLine skipwhite cache-store cluster countries dns docker finish-within group include log-format map memory messages pid-file temporary-files user workers
syn keyword jetgateSite nextgroup=jetgateLine skipwhite answers certificate client-certificates http3 idle listen match tls tls-ciphers
syn keyword jetgateRequest nextgroup=jetgateLine skipwhite allow app app-certificate app-client-certificate app-cookie app-finishes app-from app-header app-proxy app-redirect app-underscore ask buffer cache cache-ignore cache-key cache-leave-out cache-parts cache-private cache-purge cache-skip cache-stale cache-together cache-uses certificates charset compress compress-learn copy default-type deny early-hints errors errors-from-app except expires fastcgi file files guard-files header hide includes index internal limit limit-status links list log login memcached metrics need php profile purge ready-made redirect replace respond retry rewrite rules scgi set signed speed timeout token trust try type upload uwsgi webdav
syn keyword jetgateControl nextgroup=jetgateCondition,jetgateBlock skipwhite break else if

" Words behind a directive.
syn keyword jetgateOption contained after as at audience backup burst by check client down every fails failures flags for from in issuer keep key last of ok over param parents pass passes password pause per pick port public queue renew root scope secret share slow-start split sticky tries until weight with within without
" Also directives. As a match they give way to the keyword at the start of a line.
syn match jetgateOption contained /\S\@1<!limit\S\@!/
syn match jetgateOption contained /\S\@1<!except\S\@!/
syn keyword jetgateSwitch contained all always any default never none off on private unlimited
syn keyword jetgateTest contained and exists file folder is not or program
syn match jetgateQuantity contained /\S\@1<!-\?\d\+\%(\.\d\+\)\?\%(\%(ms\|[smhdwMy]\)\%(\d\+\%(ms\|[smhdwMy]\)\)*\|[kKmMgGtT][bB]\?\|%\|r\?\/[smhd]\)\?\ze[,;}]\?\S\@!/
syn match jetgatePath contained /\S\@1<!\%(\.\{0,2}\/\|@\)\%({[^[:blank:]{}]*}\|[^[:blank:]{}]\|[{}]\S\@=\)\{-}\ze[,;}]\?\S\@!/ contains=jetgateEscape,jetgateOwnValue,jetgateValue
syn match jetgateAddress contained /\S\@1<!\%([a-z][a-z0-9+.-]*:\/\/\|unix:\)[^[:blank:]{},;]*/
syn match jetgateAddress contained /\S\@1<!\%(\d\{1,3}\%(\.\d\{1,3}\)\{3}\|\[[0-9A-Fa-f:.]\+\]\|[A-Za-z0-9*._-]*:\d\@=\)\%(:\?\d\+\%(-\d\+\)\?\)\?\%(\/[^[:blank:]{},;]*\)\?/
syn match jetgateAddress contained /\S\@1<!\%(\x*:[0-9A-Fa-f:]*:\)\@=[0-9A-Fa-f:.]\+\%(\/\d\+\)\?\ze[,;}]\?\S\@!/
syn match jetgateEscape contained /\\[{"'\\]/
syn match jetgateOwnValue contained /{[A-Za-z_][A-Za-z0-9_-]*}/
syn match jetgateValue contained /{\%(host\|path\|path\.raw\|uri\|query\|?query\|?\|method\|scheme\|https\|protocol\|request\|request\.size\|id\|client\|client\.network\|client\.port\|client\.country\|client\.country-name\|client\.continent\|client\.region\|client\.region-name\|client\.city\|client\.postcode\|client\.time-zone\|client\.latitude\|client\.longitude\|client\.network-number\|client\.network-owner\|peer\|forwarded-for\|user\|signed\|signed\.until\|server\.address\|port\|front\.address\|front\.port\|front\.client\|front\.client\.port\|server\.name\|site\|file\|script\|script\.rest\|root\|root\.real\|status\|sent\|sent\.body\|seconds\|time\|time\.iso\|time\.unix\|connection\|connection\.requests\|app\|app\.port\|app\.address\|app\.status\|app\.seconds\|app\.connect\|app\.head\|app\.size\|cache\|tls\|tls\.cipher\|tls\.name\|tls\.group\|tls\.quantum\|tls\.resumed\|tls\.early\|tls\.client\|tls\.client\.name\|tls\.client\.issuer\|tls\.client\.serial\|tls\.client\.print\|http2\|http3\|version\|process\)}/
syn match jetgateValue contained /{\%(header\|cookie\|query\|form\|answer\|app\.header\|login\|token\|header-lines\|token-header\|ask\|defined\)\.[^[:blank:]{}]\+}/
syn match jetgateValue contained /{[1-9]}/

syn match jetgatePattern /\S\@1<!!\?\~\*\?\%([[:blank:]]\+["']\@!\%({[^[:blank:]{}]*}\|[^[:blank:]{}]\|[{}]\S\@=\)\{-1,}\|["']\@!\%({[^[:blank:]{}]*}\|[^[:blank:]{}]\|[{}]\S\@=\)\{-}\)\ze[,;}]\?\S\@!/ contains=jetgatePatternSign
syn match jetgatePatternSign /\S\@1<!!\?\~\*\?/ contained
syn region jetgateString start=/\S\@1<!"/ skip=/\\[\\"]/ end=/"/ contains=jetgateEscape,jetgateOwnValue,jetgateValue
syn region jetgateString start=/\S\@1<!'/ skip=/\\[\\']/ end=/'/ contains=jetgateEscape,jetgateOwnValue,jetgateValue

" A comma or a backslash at the end of a row continues the line.
syn match jetgateContinue contained /,\%(\s*\%(#.*\)\?\n\)\+\s*/ contains=jetgateComment
syn match jetgateContinue contained /\\\s*\n\s*/

syn region jetgateBlock matchgroup=jetgateBrace start=/{\%([[:blank:];}]\|$\)\@=/ end=/}\%([[:blank:];]\|$\)\@=/ fold contains=@jetgateInside
" Without "$": a match that asks for the end of the row would keep jetgateLine open.
syn match jetgateComment /\S\@1<!#.*/ contains=@Spell

syn cluster jetgateWords contains=jetgateOption,jetgateSwitch,jetgateQuantity,jetgatePath,jetgateAddress,jetgateEscape,jetgateOwnValue,jetgateValue,jetgatePattern,jetgateString,jetgateContinue,jetgateComment
syn cluster jetgateInside contains=jetgateLine,jetgateSeparator,jetgateBlockPath,jetgateEnding,jetgateServer,jetgateSite,jetgateRequest,jetgateControl,jetgateOption,jetgatePattern,jetgateString,jetgateBlock,jetgateComment

hi def link jetgateComment Comment
hi def link jetgateSiteName Title
hi def link jetgateBlockPath Function
hi def link jetgateEnding Function
hi def link jetgateServer Statement
hi def link jetgateSite Statement
hi def link jetgateRequest Statement
hi def link jetgateControl Conditional
hi def link jetgateOption Type
hi def link jetgateSwitch Boolean
hi def link jetgateTest Operator
hi def link jetgateQuantity Number
hi def link jetgatePath Directory
hi def link jetgateAddress Constant
hi def link jetgateEscape SpecialChar
hi def link jetgateValue Identifier
hi def link jetgateOwnValue Identifier
hi def link jetgatePattern String
hi def link jetgatePatternSign Operator
hi def link jetgateString String
hi def link jetgateBrace Delimiter
hi def link jetgateSeparator Delimiter

let b:current_syntax = "jetgate"

let &cpo = s:cpo_save
unlet s:cpo_save
