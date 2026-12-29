# Звонки UCR при росте задержки, потерях и смене сети

## Когда звук ещё чистый, но видео уже мешает

Обычный домашний роутер или мобильная сеть могут долго принимать пакеты в очередь без заметных потерь. Оценка доступной полосы в этот момент ещё выглядит хорошей. В UCR можно наблюдать две разные части пути.

* [totalPacketSendDelay](https://www.w3.org/TR/webrtc-stats/#dom-rtcoutboundrtpstreamstats-totalpacketsenddelay) измеряет ожидание **внутри отправителя** от упаковки RTP до передачи пакета сокету ОС. Время в очереди Wi-Fi или роутера за этой границей браузер напрямую не видит.
* [currentRoundTripTime](https://www.w3.org/TR/webrtc-stats/#dom-rtcicecandidatepairstats-currentroundtriptime) измеряет путь туда и обратно по выбранной ICE-паре. Вызов getStats может много раз вернуть одно и то же измерение. Для нового наблюдения должен продвинуться [responsesReceived](https://www.w3.org/TR/webrtc-stats/#dom-rtcicecandidatepairstats-responsesreceived). RTT включает оба направления и сам по себе не указывает место перегрузки.

В [арбитре](../../crates/ucr-realtime-web/static/media_arbiter.js) функция `observeSendQueue` проверяет эти сигналы отдельно. [Сеанс](../../crates/ucr-realtime-web/static/webrtc_session.js) использует результат в уже существующем цикле адаптации. Изменения касаются браузерных прямых звонков с native RTP и одной работающей камерой. При демонстрации экрана или неоднозначных исходящих видеопотоках у камеры нет отдельной достоверной оценки.

| Что наблюдаем | Как реагирует UCR |
| --- | --- |
| Одна пачка пакетов или постоянно высокий RTT с начала звонка | Сохраняет обычную адаптацию. |
| Два интервала подряд с ожиданием отправки от 60 мс **или** два новых повышенных RTT | В состоянии `warning` прекращает дополнительные пробы и увеличение детализации, приостанавливает повышение качества. |
| Оба сигнала подтверждены одновременно | В состоянии `congested` один раз ограничивает камеру предыдущей ступенью, минимум первой. Более строгие ограничения речи, процессора, маршрута и доступной полосы продолжают действовать. |
| Три интервала подряд без признаков давления | Снимает ограничение. Для повышения качества нужно заново выполнить штатные условия. |
| Смена пары, новое поколение ICE, замена трека или SSRC, откат счётчика, пропуск наблюдений | Прекращает использовать старые данные. Первый замер создаёт новую базу. |

Среднее ожидание одного пакета равно `1000 × ΔtotalPacketSendDelay / ΔpacketsSent` в миллисекундах. Сравниваются окна от 500 до 2000 мс по обоим часам, минимум пять пакетов. За 30 секунд сохраняется до 32 свежих измерений RTT. Из трёх и более предыдущих измерений берётся второе минимальное, чтобы один аномально низкий замер не занизил базу. Порог из штатной пробы UCR равен `max(1.5 × база, база + 50 мс)`. Нужны два превышения с интервалом до шести секунд. Повтор старого ответа не продлевает этот срок.

**Числа для секундного цикла UCR являются инженерными настройками проекта.** Их нужно сверять с полевыми данными. Указанные ниже реализации работают на разных уровнях и с разной частотой обратной связи.

## Что удалось проверить в первоисточниках

### Google, Chrome и libwebrtc

* [Реестр экспериментов](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/experiments/field_trials.py#559) связывает ключи с задачами и сроками действия. [Правила проекта](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/g3doc/field-trials.md) описывают временный характер экспериментов. В `rtc_base/experiments` есть вспомогательный код. Реестр не публикует результаты A/B-тестов. В [зеркале webrtc-sdk](https://github.com/webrtc-sdk/webrtc/blob/02b23792db1a0b33902ef2a9fa6707c9b01e5966/experiments/field_trials.py#L553) также есть `WebRTC-Audio-NetEqDelayManagerConfig` и [SafeResetOnRouteChange](https://github.com/webrtc-sdk/webrtc/blob/02b23792db1a0b33902ef2a9fa6707c9b01e5966/experiments/field_trials.py#L625).
* [Задача 42234928](https://issues.webrtc.org/issues/42234928) описывает рост задержки на узком канале. При [перезапуске BWE после смены пути](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/goog_cc_network_control.cc#166) контроллер с включённым safe reset ограничивает стартовую скорость и пересоздаёт оценки. [Окно обратной связи](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/goog_cc_network_control.cc#403) использует минимум недавних RTT. В UCR доступна статистика STUN с другой частотой. Защита сбрасывает собственные наблюдения, сохраняя владельца ICE и сквозное шифрование.
* [InterArrivalDelta](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/inter_arrival_delta.cc#120) учитывает сжатие интервалов между пакетами в пачке. В этом коде границы 5 и 100 мс относятся к приходу отдельных пакетов. [RobustThroughputEstimator](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/robust_throughput_estimator.cc#178) заменяет наибольший разрыв вторым по размеру и ограничивает оценку темпом отправки при достаточной выборке. [TrendlineEstimator](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/trendline_estimator.cc#198) сглаживает разность времён прихода и отправки. Перенос этих констант в секундный опрос браузера изменил бы их смысл.
* [Контроллер окна перегрузки](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/congestion_controller/goog_cc/congestion_window_pushback_controller.cc#45) может учитывать очередь отправителя вместе с данными в пути и ограничивать скорость кодировщика. UCR оставляет транспортный контроллер браузеру и регулирует лишь доступную приложению нагрузку.
* [Задача 42220376](https://issues.chromium.org/issues/42220376) описывает пики задержки, нарастающие за несколько пакетов. [NetEq](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/neteq/delay_manager.cc#76) отдельно оценивает риск опустошения буфера и перестановки пакетов. В [этой версии](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/neteq/delay_manager.h#33) заданы квантиль 0,95, коэффициент забывания 0,983 и пересчёт выборки через 500 мс. [Ускорение и растяжение](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/neteq/decision_logic.cc#264) остаются внутри браузера.
* В [AEC3](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_processing/aec3/suppression_gain.cc#220) усиление зависит от того, доминирует ли локальная речь. [AGC2](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_processing/agc2/adaptive_digital_gain_controller.cc#142) учитывает надёжность оценки уровня речи и ограничивает скорость изменения усиления. UCR уже запрашивает echoCancellation и autoGainControl. Реализация зависит от браузера и устройства. Дополнительный АРУ поверх этого тракта требует акустических испытаний.

### Telegram, Signal и защита речи

* В [tgcalls v2](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/v2/InstanceV2Impl.cpp#L164-L168) есть Opus in-band FEC и ptime 60 мс. [Другая реализация звонков один на один](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/v2/InstanceV2ReferenceImpl.cpp#L447-L454) проверяет доступность DRED, параметры и веса модели. [Профиль 1:1](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/group/GroupOpusDred.h#L89-L102) использует обратную связь о потерях и диапазон 48–64 кбит/с. В [групповом варианте](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/group/GroupOpusDred.h#L17-L52) при включённом DRED задаются фиксированные потери и 40 кбит/с без in-band FEC. Эти профили зависят от сборки. Обычная строка SDP не добавит браузеру модель DRED.
* [NativeNetworkingImpl](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/v2/NativeNetworkingImpl.cpp#L363-L370) использует непрерывный сбор кандидатов, приоритет перспективных пар и повторный сбор после отказа сети. В [справочной реализации](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/v2/InstanceV2ReferenceImpl.cpp#L846-L849) включены continual gathering и fast accelerate. Это нативные настройки. В UCR уже есть [проверка восстановления по медиа](secure-call-handover.md) и [ограниченное дублирование защищённых пакетов Opus](../../third_party/webrtc-ice-v0172/src/agent/handover.rs) при подходящем ICE restart на SFU до 1200 мс. Для демонстрации экрана [Telegram сохраняет разрешение](https://github.com/TelegramMessenger/tgcalls/blob/0d7cbf65aeb7510f76a1153528870b586312eb4b/tgcalls/v2/InstanceV2Impl.cpp#L579-L587), как и `applyScreenParams` в UCR.
* [RingRTC](https://github.com/signalapp/ringrtc/blob/60446f058984e3ae954f8b93914995e907ced2d4/src/rust/src/core/connection.rs#L1262-L1321) разносит уведомления о слабом канале и восстановлении по порогам и времени. Это пороги уведомлений. В [режимах экономии](https://github.com/signalapp/ringrtc/blob/60446f058984e3ae954f8b93914995e907ced2d4/src/rust/src/common/mod.rs#L824-L844) есть отдельные лимиты, а [групповое шифрование](https://github.com/signalapp/ringrtc/blob/60446f058984e3ae954f8b93914995e907ced2d4/src/rust/src/core/group_call.rs#L5239-L5246) задаётся независимо. Для UCR сохранены собственные правила допуска и защиты кадров.
* [Meta о BWE](https://engineering.fb.com/2024/03/20/networking-traffic/optimizing-rtc-bandwidth-estimation-machine-learning/) отдельно рассматривает случайные потери и перегрузку, анализирует временные ряды и проверяет переменную полосу. [Публикация о MLow](https://engineering.fb.com/2024/06/13/web/mlow-metas-low-bitrate-audio-codec/) показывает зависимость доступности FEC от битрейта и кодека. Настройка `useinbandfec=1` сама по себе не гарантирует, что в каждом пакете есть данные для восстановления.

### SFU, повторы и видеослои

* [LiveKit](https://github.com/livekit/livekit/blob/59d5b8cc0c52e8325b08966eaba82f272d31bd24/pkg/sfu/bwe/sendsidebwe/packet_group.go#L233-L247) накапливает разность интервалов получения и отправки по группам пакетов. [Детектор](https://github.com/livekit/livekit/blob/59d5b8cc0c52e8325b08966eaba82f272d31bd24/pkg/sfu/bwe/sendsidebwe/congestion_detector.go#L958-L976) разделяет предупреждение и подтверждение перегрузки. У [Pion](https://github.com/pion/interceptor/blob/0c0499fe804415ca88b20c6313d14b1e42fb15d2/pkg/gcc/send_side_bwe.go#L224-L236) задержка и потери также обрабатываются раздельно. [mediasoup](https://github.com/versatica/mediasoup/blob/7ac5d26a0f2b91900b60ac23f381454360048844/worker/src/RTC/BWE/TrendlineEstimator.cpp#L259-L288) проверяет длительность и направление тренда перед подтверждением перегрузки.
* [Селектор слоёв LiveKit](https://github.com/livekit/livekit/blob/59d5b8cc0c52e8325b08966eaba82f272d31bd24/pkg/sfu/videolayerselector/dependencydescriptor.go#L258-L275) отслеживает ранее пропущенные опорные кадры. [Селектор VP9](https://github.com/livekit/livekit/blob/59d5b8cc0c52e8325b08966eaba82f272d31bd24/pkg/sfu/videolayerselector/vp9.go#L46-L72) проверяет ключевой кадр при старте. Ограничение отправителя в этом изменении не выполняет выбор слоя на SFU. Эту задачу отдельно рассматривает [PR #462](https://github.com/mailsvb2-bot/Universal-Communication-Runtime/pull/462).
* [NACK в libwebrtc](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/video_coding/nack_requester.cc#243) учитывает RTT, [Pion](https://github.com/pion/interceptor/blob/0c0499fe804415ca88b20c6313d14b1e42fb15d2/pkg/nack/generator_option.go#L26-L43) предоставляет настраиваемые ограничения. В [UCR](../../crates/ucr-webrtc/src/rtp_forward/feedback.rs) уже есть немедленный первый NACK для потерь на входе SFU, интервал повторов 60 мс, до шести попыток и срок 450 мс. [RFC 8854, раздел 8](https://www.rfc-editor.org/rfc/rfc8854.html#section-8) привязывает выбор FEC или повтора к оставшемуся бюджету задержки. Универсального порога 120 мс в этих источниках нет.

## Как читать диагностику

В [ограниченную историю звонка](../../crates/ucr-realtime-web/static/media_diagnostics.js) добавлены только числа и названия состояний. Идентификаторы ICE-пар, SSRC и ссылки на треки нужны внутри текущего сеанса и не попадают в новые поля. Значение `null` означает отсутствие достоверного замера.

| Поле | Смысл |
| --- | --- |
| `videoSendDelayMs`, `routeBaselineRttMs`, `sendQueueState` | Среднее ожидание отправки, база RTT выбранного пути и состояние защиты. Для проверки результата рядом есть `appliedCameraCapBps`. |
| `bufferMs`, `bufferTargetMs`, `bufferMinimumMs` | Фактическое ожидание, цель браузера и [сетевой минимум](https://www.w3.org/TR/webrtc-stats/#dom-rtcinboundrtpstreamstats-jitterbufferminimumdelay) без добавки от A/V-синхронизации и приложения. Берутся приращения суммарных задержек за окно, делённые на приращение числа выпущенных сэмплов. |
| `playoutFloorMs` | Текущая [подсказка приёмнику](https://www.w3.org/TR/webrtc/#dom-rtcrtpreceiver-jitterbuffertarget), которой управляет UCR. Она может отличаться от фактической задержки. |
| `fecPackets`, `fecPacketsDiscarded` | Отдельные [счётчики FEC](https://www.w3.org/TR/webrtc-stats/#dom-rtcinboundrtpstreamstats-fecpacketsreceived). [Декодер Opus](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/codecs/opus/audio_decoder_opus.cc#46) выделяет дополнительный кадр. NetEq независимо учитывает [приём](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/neteq/neteq_impl.cc#348) и [отбрасывание](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/modules/audio_coding/neteq/statistics_calculator.cc#276). Разность двух счётчиков за секунду не показывает число спасённых кадров. |

Приёмник может задать от 40 до 80 мс только после трёх последовательных окон с подтверждённым воспроизведением, отброшенными пакетами, маскировкой потерь речи от 2% и джиттером от 15 мс. Новая проверка учитывает фактическую задержку, цель браузера и сетевой минимум. Если браузер уже обеспечивает достаточный запас, UCR оставляет его настройку в покое. Подсказка снимается при достижении её сетевым минимумом, после десяти стабильных окон или при смене владельца. Значение, которое установило другое приложение, сохраняется.

В обсуждениях [изменения jitter в Chrome](https://groups.google.com/g/discuss-webrtc/c/AbA7QhAIdiU) и [синхронизации аудио и видео](https://groups.google.com/g/discuss-webrtc/c/yExd2Kou54c) описаны случаи, когда изменение цели буфера и наблюдаемая задержка расходились. Это отчёты пользователей. Определения счётчиков взяты из W3C.

## Воспроизведение

Из корня репозитория с Node 24 можно выполнить следующие проверки.

```sh
node tools/test_send_queue.mjs
node tools/test_camera_arbiter_stage1.mjs
node tools/test_path_quality_r5.mjs
node tools/test_rtp_field_diagnostics.mjs
```

Контрольный сценарий `cameraWithSendDelay` воспроизведён на [базовой версии UCR](https://github.com/mailsvb2-bot/Universal-Communication-Runtime/commit/6eaf87b27ddcdfb0bcfb2708fffd1725c171ee7a) и с новой защитой. После 20 секунд прогрева RTT меняется с 50 до 220 мс, среднее ожидание отправки с 5 до 85 мс. Через девять секунд RTT возвращается к 50 мс, ожидание падает до 3 мс. Все отчёты приходят раз в секунду, потери равны нулю, оценка полосы остаётся 3 Мбит/с.

| Момент | Лимит видео в базовой версии, кбит/с | Лимит видео с защитой, кбит/с | Лимит Opus с защитой, кбит/с |
| --- | ---: | ---: | ---: |
| До нагрузки и первый интервал | 2200 | 2200 | 96 |
| Второй и девятый интервалы нагрузки | 2200 | 700 | 64 |
| Третий интервал после нормализации | 2200 | 700 | 96 |
| Седьмой интервал после нормализации | 2200 | 1500 | 96 |
| Восемнадцатый интервал после нормализации | 2200 | 2200 | 96 |

Таблица показывает заданные кодировщику ограничения. Фактический поток может быть ниже. Обе версии обошлись без запросов на восстановление соединения. Отдельно проверяются старые ответы STUN, несколько источников, повторный сбор ICE с тем же ID, защита речи и возврат видео.

Для полевого сравнения нужны одинаковые устройства и маршруты с изменённой и исходной сборками. Полезно раздельно воспроизвести длинный стабильный RTT, очередь при загрузке исходящего канала, случайные потери без роста задержки, короткую пачку и переход Wi-Fi → LTE → Wi-Fi. Сравнивать следует время без воспроизведения речи, маскировку потерь, фактическое ожидание в буфере, остановки видео и число перезапусков ICE. Синтетические проверки подтверждают решения контроллера. Измерений выигрыша на физических роутерах пока нет.

## Когда запрашивать ключевой кадр

[Google VideoReceiveStream2](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/video/video_receive_stream2.cc#1031) при таймауте декодирования учитывает активность потока и уже поступающий ключевой кадр. [Повтор запроса](https://webrtc.googlesource.com/src/+/6a7de967cad47f48ae88634ffe84ed0c537e78f2/video/video_receive_stream2.cc#1195) зависит от срока и прогресса приёма. [LiveKit](https://github.com/livekit/livekit/blob/59d5b8cc0c52e8325b08966eaba82f272d31bd24/pkg/sfu/downtrack.go#L984-L1033) при выборе слоя проверяет синхронизацию и возможность отправки, планирует повторы по удвоенному RTT в пределах 200–1000 мс и останавливает таймер, когда ожидать больше нечего.

В браузерном UCR декодер уже может получать новые кадры, пока элемент video перестал их показывать. Если счётчик декодирования растёт, UCR оставляет восстановление локальному проигрывателю и пропускает обычный запрос ключевого кадра в этом интервале. При остановке декодирования пятисекундный интервал обычных запросов контролирует канал данных. Проверка подписок сохраняет отдельное расписание. Счётчик отправок растёт только при успешном вызове send. Получение запроса другой стороной нужно проверять отдельно.

В тесте с секундным опросом первый запрос уходит на третьей секунде. Раньше отклонённая попытка на шестой секунде учитывалась как отправленная и откладывала следующую до девятой. Теперь второй запрос проходит на восьмой. Проверка выполняется командой `node tools/test_native_rtp_receive_truth.mjs`. Этот сценарий измеряет расписание запросов. При нулевом лимите камеры у отправителя повтор запроса сам по себе видео не вернёт.
