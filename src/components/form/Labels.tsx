/**
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import { TagsInput, type TagsInputProps } from '@mantine/core';
import { useCallback, useMemo, useState } from 'react';
import {
  type FieldValues,
  useController,
  type UseControllerProps,
} from 'react-hook-form';
import { useTranslation } from 'react-i18next';

import type { APISIXType } from '@/types/schema/apisix';

import {
  labelsToTags,
  parseLabelTag,
  tagsToLabels,
} from './labels-conversion';
import { genControllerProps } from './util';

export type FormItemLabels<T extends FieldValues> = UseControllerProps<T> &
  Omit<TagsInputProps, 'value' | 'onChange' | 'onBlur' | 'defaultValue'> & {
    onChange?: (value: APISIXType['Labels']) => void;
    defaultValue?: APISIXType['Labels'];
    /** label keys edited elsewhere (the Project dropdown): not shown, and kept as they are */
    hiddenKeys?: string[];
  };

export const FormItemLabels = <T extends FieldValues>(
  props: FormItemLabels<T>
) => {
  const { hiddenKeys = [], ...ownProps } = props;
  const { controllerProps, restProps } = genControllerProps(ownProps);
  const {
    field: { value, onChange: fOnChange, name: fName, ...restField },
    fieldState,
  } = useController<T>(controllerProps);
  const { t } = useTranslation();
  const [internalError, setInternalError] = useState<string | null>();

  const hidden = useMemo(
    () =>
      Object.fromEntries(
        Object.entries((value ?? {}) as Record<string, string>).filter(([k]) => hiddenKeys.includes(k))
      ),
    [value, hiddenKeys]
  );
  const values = useMemo(
    () => labelsToTags(value).filter((tag) => !hiddenKeys.some((k) => tag.startsWith(`${k}:`))),
    [value, hiddenKeys]
  );

  const handleSearchChange = useCallback(
    (val: string) => {
      // when clear input, val can be ''
      if (val && !parseLabelTag(val)) {
        setInternalError(t('form.basic.labels.errorFormat'));
        return;
      }
      setInternalError(null);
    },
    [t]
  );

  const handleChange = useCallback(
    (vals: string[]) => {
      const parsed = tagsToLabels(vals, value);
      // a hidden key cannot be typed here: the dropdown that owns it decides
      if (!parsed) {
        setInternalError(t('form.basic.labels.errorFormat'));
        return;
      }
      if (Object.keys(parsed).some((k) => hiddenKeys.includes(k))) {
        setInternalError(t('form.basic.labels.ownField', { key: hiddenKeys.join(', ') }));
        return;
      }
      const obj = { ...parsed, ...hidden };
      setInternalError(null);
      fOnChange(obj);
      restProps.onChange?.(obj);
    },
    [fOnChange, restProps, t, value, hiddenKeys, hidden]
  );

  return (
    <>
      <input name={fName} type="hidden" />
      <TagsInput
        acceptValueOnBlur
        clearable
        value={values}
        onSearchChange={handleSearchChange}
        splitChars={[',']}
        label={t('form.basic.labels.title')}
        placeholder={t('form.basic.labels.placeholder')}
        error={internalError || fieldState.error?.message}
        {...restField}
        {...restProps}
        onChange={handleChange}
      />
    </>
  );
};
