#include <EGL/egl.h>
#include <GLES3/gl32.h>
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

extern void fixture_set_context(unsigned);

static void check_without_context(void) {
    fixture_set_context(0);
    assert(glGetString(GL_VERSION) == NULL);
    assert(glGetError() == GL_INVALID_OPERATION);
    assert(glGetStringi(GL_EXTENSIONS, 0) == NULL);
    assert(glGetError() == GL_INVALID_OPERATION);
    GLint integer = -1;
    GLfloat floating = -1;
    GLboolean boolean = GL_FALSE;
    GLint64 wide = -1;
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &integer);
    assert(integer == -1 && glGetError() == GL_INVALID_OPERATION);
    glGetFloatv(GL_MAX_TEXTURE_SIZE, &floating);
    assert(floating == -1 && glGetError() == GL_INVALID_OPERATION);
    glGetBooleanv(GL_MAX_TEXTURE_SIZE, &boolean);
    assert(boolean == GL_FALSE && glGetError() == GL_INVALID_OPERATION);
    glGetInteger64v(GL_MAX_TEXTURE_SIZE, &wide);
    assert(wide == -1 && glGetError() == GL_INVALID_OPERATION);
}

static void check_with_context(unsigned value) {
    fixture_set_context(value);
    assert(strcmp((const char *)glGetString(GL_VERSION), "OpenGL ES 3.2 dispatch fixture") == 0);
    assert(strcmp((const char *)glGetStringi(GL_EXTENSIONS, 0), "GL_EXT_dispatch_fixture") == 0);
    GLint integer = -1;
    GLfloat floating = -1;
    GLboolean boolean = GL_FALSE;
    GLint64 wide = -1;
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &integer);
    glGetFloatv(GL_MAX_TEXTURE_SIZE, &floating);
    glGetBooleanv(GL_MAX_TEXTURE_SIZE, &boolean);
    glGetInteger64v(GL_MAX_TEXTURE_SIZE, &wide);
    assert(integer == 4096 && floating == 4096 && boolean == GL_TRUE && wide == 4096);
    assert(glGetError() == GL_NO_ERROR);
    assert(glGetString(0) == NULL && glGetError() == GL_INVALID_ENUM);
}

static void *other_thread(void *unused) {
    (void)unused;
    check_without_context();
    check_with_context(2);
    check_without_context();
    return NULL;
}

int main(void) {
    void *wrong = dlopen("libwrong-GLESv1.so", RTLD_NOW | RTLD_LOCAL);
    assert(wrong);
    assert(dlsym(RTLD_NEXT, "glGetString") == dlsym(wrong, "glGetString"));
    assert(dlsym(RTLD_NEXT, "eglQueryString") == dlsym(wrong, "eglQueryString"));
    assert(strcmp(eglQueryString((EGLDisplay)1, EGL_VENDOR), "EGL dispatch fixture") == 0);
    PFNGLGETSTRINGPROC query = (PFNGLGETSTRINGPROC)eglGetProcAddress("glGetString");
    assert(query && query(GL_VERSION) == NULL && glGetError() == GL_INVALID_OPERATION);
    assert(eglGetProcAddress("missing") == NULL);
    check_without_context();
    check_with_context(1);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, other_thread, NULL) == 0);
    assert(pthread_join(thread, NULL) == 0);
    assert(eglGetCurrentContext() == (EGLContext)1);
    assert(strcmp((const char *)glGetString(GL_VERSION), "OpenGL ES 3.2 dispatch fixture") == 0);
    check_without_context();
    check_with_context(3);
    puts("GLES dispatch contract passed");
    return 0;
}
